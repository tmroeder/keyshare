/-
  # The vocabulary of `KeyshareSpec.lean`

  The theorems in `KeyshareSpec.lean` are written with the definitions in
  this file. Each definition is short, uses only the ones above it, and can
  be checked on its own: read its comment, then check that the Lean says the
  same thing. Once a definition is checked, later ones and the theorems can
  be read using its name alone.

  ## Reading Aeneas's translation of Rust

  The functions named `keyshare_core.*` are the Rust functions of `core/src/`,
  translated to Lean by Aeneas (`KeyshareCore/Funs.lean`, generated, not
  edited).
  * `U8`, `Usize`: Rust's `u8` and `usize`; `x.val` is the value as a natural
    number. `Usize.max` is `2^64 - 1` on the 64-bit targets keyshare runs on.
  * `Slice U8`: a Rust `&[u8]`. `s.val` is its list of bytes, `s.length` the
    length.
  * `alloc.vec.Vec U8`: a Rust `Vec<u8>`; `v.val` is its list of bytes, and
    `alloc.vec.Vec.deref v` is `&v` (the same bytes, as a slice).
  * `Result α`: the result of running a Rust function: `ok v` if it returns
    `v`; otherwise it panicked or did not terminate.
  * `m ⦃ r => P r ⦄`: running `m` returns normally (no panic, terminates) and
    the returned value `r` satisfies `P`.
  * `core.result.Result.Ok` / `.Err`: Rust's `Result` variants, written
    `.Ok` and `.Err`.
-/
import Mathlib
import KeyshareCore

open Aeneas Aeneas.Std Result

namespace KeyshareSpec

/-! ## Basics -/

/-- `x` fits in a `usize`. Every theorem assumes this of a few sizes (input
lengths plus a little): it only rules out inputs bigger than 2^64 bytes. -/
def Fits (x : Nat) : Prop := x ≤ Usize.max

/-- A Rust function that returns `Result<T, E>` succeeds exactly when the
condition `valid` holds: running it gives `Ok v` with `good v` when `valid`
holds, and `Err` when it does not. -/
def SucceedsIff {T E : Type} (valid : Prop) (good : T → Prop) (r : core.result.Result T E) : Prop :=
  match r with
  | .Ok v => valid ∧ good v
  | .Err _ => ¬ valid

/-- `bytes` is the lines `lines` one after another, and `lens` lists their
lengths. This is how the Rust code passes a list of byte strings (shares, or
the lines of a file) in two flat buffers. -/
def Joined (bytes : List U8) (lens : List Usize) (lines : List (List U8)) : Prop :=
  bytes = lines.flatten ∧ lens.map (·.val) = lines.map List.length

/-! ## Inputs to splitting -/

/-- A threshold `t` of `n` shares: `1 ≤ t ≤ n ≤ 255`. -/
def ValidThreshold (t n : Usize) : Prop := 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255

/-- What `split_shamir secret coeffs t n` needs: a valid threshold, and one
random byte per byte of secret for each of the `t - 1` coefficients. -/
def ShamirInputs (secret coeffs : Slice U8) (t n : Usize) : Prop :=
  ValidThreshold t n ∧ coeffs.length = secret.length * (t.val - 1)

/-- What `split_xor secret randoms n` needs: at least one share, and one
random byte per byte of secret for each share but the last. -/
def XorInputs (secret randoms : Slice U8) (n : Usize) : Prop :=
  1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length

/-! ## Shares -/

/-- A Rust `Vec<Vec<u8>>` (the shares `split_*` returns) as a list of byte lists. -/
def shareList (v : alloc.vec.Vec (alloc.vec.Vec U8)) : List (List U8) := v.val.map (·.val)

/-- Running a `split_*` call returns `Ok shares`, and the shares (as a list)
satisfy `P`. -/
def ReturnsShares
    (m : Result (core.result.Result (alloc.vec.Vec (alloc.vec.Vec U8)) keyshare_core.sharing.Error))
    (P : List (List U8) → Prop) : Prop :=
  m ⦃ r => ∃ shares, r = .Ok shares ∧ P (shareList shares) ⦄

/-- There are `n` shares, and share `j` (counting from 0) is the header bytes
`header j` followed by `bodyLen` more bytes. -/
def Shaped (shares : List (List U8)) (n : Nat) (header : Nat → List Nat) (bodyLen : Nat) : Prop :=
  shares.length = n ∧ ∀ j < n,
    (shares.getD j []).length = (header j).length + bodyLen ∧
    ((shares.getD j []).take (header j).length).map (·.val) = header j

/-- `J` names distinct shares among `n` (indices counting from 0). -/
def Distinct (J : List Nat) (n : Nat) : Prop := J.Nodup ∧ ∀ j ∈ J, j < n

/-- The shares with indices `J`, in the order of `J`. -/
def pick (shares : List (List U8)) (J : List Nat) : List (List U8) :=
  J.map (fun j => shares.getD j [])

/-- `P` holds for every choice of `t` or more of the `n` shares, in any
order. -/
def ForEachChoice (t n : Nat) (shares : List (List U8)) (P : List (List U8) → Prop) : Prop :=
  ∀ J, Distinct J n → t ≤ J.length → P (pick shares J)

/-! ## Combining shares -/

/-- `combine` takes the shares one after another in `bytes`, with their
lengths in `lens`. -/
def Encodes (bytes : Slice U8) (lens : Slice Usize) (shares : List (List U8)) : Prop :=
  Joined bytes.val lens.val shares

/-- However the shares `chosen` are passed in, `combine` with threshold `thr`
succeeds, and its result `c` satisfies `Q`. -/
def CombinesTo (chosen : List (List U8)) (thr : Option Usize)
    (Q : keyshare_core.sharing.Combined → Prop) : Prop :=
  ∀ bytes lens, Encodes bytes lens chosen →
    keyshare_core.sharing.combine bytes lens thr ⦃ res => ∃ c, res = .Ok c ∧ Q c ⦄

/-- `combine` returns exactly `secret`, and reports no bad shares. -/
def Recovers (chosen : List (List U8)) (thr : Option Usize) (secret : Slice U8) : Prop :=
  CombinesTo chosen thr (fun c => c.secret.val = secret.val ∧ c.bad_shares.val = [])

/-- If `combine` returns a secret at all, it is `secret`. -/
def NeverWrong (chosen : List (List U8)) (thr : Option Usize) (secret : Slice U8) : Prop :=
  ∀ bytes lens, Encodes bytes lens chosen →
    ∀ c, keyshare_core.sharing.combine bytes lens thr = ok (.Ok c) → c.secret.val = secret.val

/-- The number of positions where two lists of shares differ. -/
def changed (a b : List (List U8)) : Nat :=
  (List.range a.length).countP (fun q => a.getD q [] != b.getD q [])

/-- `recv` is the shares `sent` with at most `m` of them altered. An altered
share keeps its length and its two header bytes; anything after the header
can change. -/
def AlteredAtMost (m : Nat) (recv sent : List (List U8)) : Prop :=
  recv.length = sent.length ∧
  (∀ q < sent.length, (recv.getD q []).length = (sent.getD q []).length ∧
    (recv.getD q []).take 2 = (sent.getD q []).take 2) ∧
  changed recv sent ≤ m

/-! ## What a coalition sees -/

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

/-- Fewer than `t` of the `n` shares. -/
def TooFew (J : List Nat) (t n : Nat) : Prop := (∀ j ∈ J, j < n) ∧ J.length < t

/-- Some of the `n` shares, but not all: at least one is missing. -/
def MissesOne (J : List Nat) (n : Nat) : Prop := (∀ j ∈ J, j < n) ∧ ∃ i < n, i ∉ J

/-! ## Secrecy -/

/-- How many choices of the randomness `r` give the view `v` for secret `s`.
With uniformly random `r`, the probability of seeing `v` is this count
divided by the number of possible `r`. -/
noncomputable def count {S R V : Type} [Fintype R] [DecidableEq V] (view : S → R → V)
    (s : S) (v : V) : Nat :=
  (Finset.univ.filter (fun r => view s r = v)).card

/-- **Perfect secrecy.** Every view `v` arises from exactly as many choices
of the randomness under any two secrets `s` and `s'`. So with uniformly
random randomness, the view has the same distribution whatever the secret
is. -/
def PerfectlyHides {S R V : Type} [Fintype R] [DecidableEq V] (view : S → R → V) : Prop :=
  ∀ s s' v, count view s v = count view s' v

/-- A probability distribution on a finite type: non-negative weights that
sum to 1. -/
structure ProbDist (X : Type) [Fintype X] where
  w : X → ℝ
  nonneg : ∀ x, 0 ≤ w x
  sum_one : ∑ x, w x = 1

section Prob
variable {X : Type} [Fintype X]

/-- The probability that the test `T` accepts, under `ν`. -/
def ProbDist.prob (ν : ProbDist X) (T : X → Bool) : ℝ := ∑ x, if T x then ν.w x else 0

/-- The probability that `T` accepts on uniformly random input. -/
noncomputable def uprob (T : X → Bool) : ℝ :=
  ((Finset.univ.filter (fun x => T x = true)).card : ℝ) / Fintype.card X

/-- The advantage of the test `T` in telling `ν` from uniform. A generator is
good if every efficient test has small advantage. -/
noncomputable def ProbDist.adv (ν : ProbDist X) (T : X → Bool) : ℝ := |ν.prob T - uprob T|
end Prob

/-- **Secrecy with a real generator.** Let the secret and the randomness come
from a generator, jointly distributed as `ν`. For any test `D` (which may
also look at the secret), the probability that `D` accepts the real view
differs from the probability that it accepts the view of a fixed dummy
secret `s₀` (with the same randomness) by at most the advantage of two tests
in telling the generator from uniform. Those two tests are `D` run on the
real view and on the dummy view. -/
def HidesWithGenerator {S R V : Type} [Fintype S] [Fintype R] (view : S → R → V) : Prop :=
  ∀ (ν : ProbDist (S × R)) (D : S → V → Bool) (s₀ : S),
    let real := fun p : S × R => D p.1 (view p.1 p.2)
    let dummy := fun p : S × R => D p.1 (view s₀ p.2)
    |ν.prob real - ν.prob dummy| ≤ ν.adv real + ν.adv dummy

/-! ## The line code

A payload of `bytes` bytes is written as lines of 20 bytes (the last padded
with zeros), grouped into blocks of `k` data lines, each followed by `p`
parity lines. Line `q` of block `b` is line number `b · (k + p) + q`
(counting from 0) of the whole file. All lines are given to `fec::decode`
one after another in one byte list, with a flag per line saying whether it
was read.
-/

/-- The layout of the lines: payload size, data and parity lines per block. -/
structure Layout where
  bytes : Nat
  k : Nat
  p : Nat

/-- The layout `fec::encode payload k p` uses. -/
def fecLayout (payload : Slice U8) (k p : Usize) : Layout := ⟨payload.length, k.val, p.val⟩

/-- A layout `fec::encode` accepts: a non-empty payload, at least one data
line per block, and at most 255 lines per block. -/
def Layout.Valid (L : Layout) : Prop := 0 < L.bytes ∧ 0 < L.k ∧ L.k + L.p ≤ 255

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

/-! ## Counting the lines of a block

Decoding works block by block, so the conditions for it are counts of the
lines of each block.
-/

/-- The number of lines `i` of block `b` for which `counts i` holds. -/
def countInBlock (counts : Nat → Bool) (bytes k p b : Nat) : Nat :=
  ((List.range (blockData bytes k b + p)).filter (fun q => counts (b * (k + p) + q))).length

/-- The number of lines of block `b` that were read. -/
def readIn (present : List Bool) (bytes k p b : Nat) : Nat :=
  countInBlock (fun i => present.getD i false) bytes k p b

/-- The number of lines of block `b` that were read but differ from the lines
`sent`. -/
def wrongLines (sent recv : List U8) (present : List Bool) (bytes k p b : Nat) : Nat :=
  countInBlock (fun i => present.getD i false && lineAt recv i != lineAt sent i) bytes k p b

/-- Each block has at least as many lines counted by `avail` as it has data
lines. -/
def EnoughInEachBlock (L : Layout) (avail : Nat → Nat) : Prop :=
  ∀ b < numBlocks L.bytes L.k, blockData L.bytes L.k b ≤ avail b

/-- Each block has at least as many lines read as it has data lines. -/
def EnoughRead (L : Layout) (present : List Bool) : Prop :=
  EnoughInEachBlock L (readIn present L.bytes L.k L.p)

/-- In each block, at most half the surplus of read lines (lines read minus
data lines) differs from the lines `sent`. -/
def FewWrongInEachBlock (L : Layout) (sent recv : List U8) (present : List Bool) : Prop :=
  ∀ b < numBlocks L.bytes L.k,
    wrongLines sent recv present L.bytes L.k L.p b ≤
      (readIn present L.bytes L.k L.p b - blockData L.bytes L.k b) / 2

/-- Every line that was read is the line that was sent. -/
def ReadCorrectly (L : Layout) (sent recv : List U8) (present : List Bool) : Prop :=
  ∀ i < totalLines L.bytes L.k L.p, present.getD i false = true → lineAt recv i = lineAt sent i

/-! ## The encrypted container -/

/-- What the container code assumes of its two primitives (implemented with
RustCrypto in `src/crypto.rs`): AES-256 on one block never fails and returns
16 bytes, and HMAC-SHA512 never fails and returns 64 bytes. Nothing else is
assumed about them. -/
structure PrimitivesOk {P : Type} (inst : keyshare_core.container.Primitives P) (p : P) : Prop where
  aes : ∀ k b, inst.aes256_block p k b ⦃ v => v.val.length = 16 ⦄
  hmac : ∀ k m, inst.hmac_sha512 p k m ⦃ v => v.val.length = 64 ⦄

/-- `container::open` of `sealed` under key `material` succeeds and returns
exactly `plaintext`. -/
def OpensTo {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (sealed material : Slice U8) (plaintext : List U8) : Prop :=
  keyshare_core.container.open inst p sealed material ⦃ r => ∃ v, r = .Ok v ∧ v.val = plaintext ⦄

/-! ## The printed text format -/

/-- What the text code assumes of SHA-512 (implemented with RustCrypto in
`src/crypto.rs`): it never fails and returns 64 bytes. -/
def HashOk {H : Type} (inst : keyshare_core.text.Hash H) (hash : H) : Prop :=
  ∀ m, inst.sha512 hash m ⦃ d => d.val.length = 64 ⦄

/-- The layout of the lines a header describes. -/
def layoutOf (h : keyshare_core.text.Header) : Layout := ⟨h.bytes.val, h.k.val, h.p.val⟩

/-- Where numbered line `i` (counting from 0) is among the lines of a file:
after the header line, with an empty line between blocks of `k + p` lines. -/
def numberedAt (k p i : Nat) : Nat := 1 + i + i / (k + p)

/-- How many of block `b`'s numbered lines of the file `out` appear in
`input`. -/
def keptIn (out input : List (List U8)) (bytes k p b : Nat) : Nat :=
  countInBlock (fun i => decide (out.getD (numberedAt k p i) [] ∈ input)) bytes k p b

/-- Each block has at least as many of its numbered lines of `out` in `input`
as it has data lines. -/
def EnoughKept (L : Layout) (out input : List (List U8)) : Prop :=
  EnoughInEachBlock L (keptIn out input L.bytes L.k L.p)

/-- Every line of `input` is empty, a comment (starts with `#`, byte 35), or
a line of `out`. -/
def OnlyLinesOf (out input : List (List U8)) : Prop :=
  ∀ l ∈ input, l = [] ∨ l.head? = some 35#u8 ∨ l ∈ out

/-! ### Typos within a line -/

/-- The 32 characters of the printed alphabet,
`0123456789ABCDEFGHJKMNPQRSTVWXYZ`. -/
def base32Alphabet : List U8 :=
  [48#u8, 49#u8, 50#u8, 51#u8, 52#u8, 53#u8, 54#u8, 55#u8, 56#u8, 57#u8,
   65#u8, 66#u8, 67#u8, 68#u8, 69#u8, 70#u8, 71#u8, 72#u8, 74#u8, 75#u8,
   77#u8, 78#u8, 80#u8, 81#u8, 82#u8, 83#u8, 84#u8, 86#u8, 87#u8, 88#u8,
   89#u8, 90#u8]

/-- Consecutive pairs of characters: the symbols of the code within a printed
line (an odd last character is dropped). -/
def symbolPairs {α : Type} : List α → List (α × α)
  | a :: b :: t => (a, b) :: symbolPairs t
  | _ => []

/-- How many symbols (pairs of characters) of `typed` differ from the symbols
in the same places of `printed`. -/
def symbolErrors (printed typed : List U8) : Nat :=
  ((symbolPairs typed).zip (symbolPairs printed)).countP (fun q => q.1 != q.2)

end KeyshareSpec
