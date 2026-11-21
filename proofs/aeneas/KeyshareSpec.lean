/-
  # What keyshare's core code is proved to do

  This file and `KeyshareSpec/Defs.lean` are the parts to review. Each
  theorem below is a statement about the Rust functions in `core/src/`, as
  translated to Lean by Aeneas: `split_shamir`, `split_xor` and `combine`
  (secret sharing), `fec::encode` and `fec::decode` (the error-correcting
  line code of the printed format), `text::encode` and `text::decode` (the
  printed format itself: header line, base32 lines with numbers and
  checksums), and `container::seal` and `container::open` (the encrypted
  file). The proofs live elsewhere
  (`CodeProofs/`); Lean
  checks that they prove exactly these statements. At the end, the build
  fails if any of these theorems depends on an unproved assumption (`sorry`)
  or on any axiom other than Lean's three standard ones and the exhaustive
  GF(2^8) table checks.

  `Defs.lean` explains the notation. In short: `m ⦃ r => P r ⦄` means that
  running the Rust function `m` returns normally (it does not panic and it
  terminates), and its result `r` satisfies `P`.

  ## What is trusted

  * Aeneas and Charon translate the Rust code faithfully (and rustc compiles
    it faithfully).
  * Lean's kernel, and the compiled evaluation behind `native_decide`, used
    once per GF(2^8) law (associativity of multiplication, and so on) to
    check it over all 256 or 65536 or 16777216 byte combinations.
  * `Usize.max` is 2^64 - 1: keyshare runs on 64-bit targets.
  * AES-256, HMAC-SHA512 and SHA-512 (RustCrypto): only that they return
    16, 64 and 64 bytes (`PrimitivesOk`, `HashOk`) for the theorems below;
    the cryptographic strength of AES and HMAC for confidentiality and
    integrity.
  * The thin layer in `src/` that is not proved: reading `/dev/urandom` into
    the randomness buffers (`src/sharing.rs`), file I/O, splitting a file
    into lines and the `#` instruction comments (`src/armor.rs`), the
    command line (`src/cli.rs`), and the reading of Go-version files
    (`src/gocompat.rs`).
-/
import CodeProofs.Top
import CodeProofs.TextDecode
import KeyshareSpec.Defs

open Aeneas Aeneas.Std Result
open KeyshareSpec

namespace KeyshareSpec

open keyshare_core.sharing (split_shamir split_xor combine)

/-! ## Shamir (t-of-n) sharing

`split_shamir secret coeffs t n` splits `secret` into `n` shares, any `t` of
which recover it. `coeffs` must hold `secret.length · (t - 1)` uniformly random
bytes (the caller reads them from `/dev/urandom`).
-/

/-- **Shape.** With `1 ≤ t ≤ n ≤ 255` and the right amount of randomness,
`split_shamir` returns `n` shares; share `j` (counting from 0) is two header
bytes `[1, j + 1]` followed by as many bytes as the secret. Otherwise it
returns an error. It never panics. -/
theorem split_shamir_shape (secret coeffs : Slice U8) (t n : Usize)
    (hsize : secret.length + 2 ≤ Usize.max) (hover : secret.length * (t.val - 1) ≤ Usize.max) :
    split_shamir secret coeffs t n ⦃ r =>
      match r with
      | .Ok shares => (1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
            coeffs.length = secret.length * (t.val - 1)) ∧
          (shareList shares).length = n.val ∧
          ∀ j < n.val, ((shareList shares).getD j []).length = secret.length + 2 ∧
            (((shareList shares).getD j []).take 2).map (·.val) = [1, j + 1]
      | .Err _ => ¬ (1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
            coeffs.length = secret.length * (t.val - 1)) ⦄ :=
  KeyshareCode.split_shamir_shape_proof secret coeffs t n hsize hover

/-- **Any `t` shares recover the secret.** With valid parameters,
`split_shamir` succeeds, and for any `t` or more distinct shares `J` (in any
order), `combine` returns exactly the secret and reports no bad shares. The
threshold passed to `combine` can be `t`, or unknown (`none`: shares from the
Go version carry no threshold). -/
theorem shamir_round_trip (secret coeffs : Slice U8) (t n : Usize)
    (hvalid : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
      coeffs.length = secret.length * (t.val - 1))
    (hsize : secret.length + 2 ≤ Usize.max) :
    split_shamir secret coeffs t n ⦃ r => ∃ shares, r = .Ok shares ∧
      ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → t.val ≤ J.length →
      ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens (pick (shareList shares) J) →
      ∀ thr : Option Usize, (thr = some t ∨ thr = none) →
        combine bytes lens thr ⦃ res => ∃ c, res = .Ok c ∧
          c.secret.val = secret.val ∧ c.bad_shares.val = [] ⦄ ⦄ :=
  KeyshareCode.shamir_round_trip_proof secret coeffs t n hvalid hsize

/-- **Corrupted shares never give a wrong secret.** Take distinct shares `J`
(at least `t`), and let any of them be altered after the two-byte header, as
long as at most `(|J| - t) / 2` are altered. If `combine` then returns a
secret, it is the right one.

(Whether `combine` succeeds in that case depends on Berlekamp–Welch finding the
polynomial, which is tested but not proved; with no altered shares it always
succeeds, by `shamir_round_trip`.) -/
theorem shamir_corrupted (secret coeffs : Slice U8) (t n : Usize)
    (hvalid : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
      coeffs.length = secret.length * (t.val - 1))
    (hsize : secret.length + 2 ≤ Usize.max) :
    split_shamir secret coeffs t n ⦃ r => ∃ shares, r = .Ok shares ∧
      ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → t.val ≤ J.length →
      ∀ recv : List (List U8), recv.length = J.length →
      (∀ q < J.length, (recv.getD q []).length = ((pick (shareList shares) J).getD q []).length ∧
        (recv.getD q []).take 2 = ((pick (shareList shares) J).getD q []).take 2) →
      changed recv (pick (shareList shares) J) ≤ (J.length - t.val) / 2 →
      ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens recv →
      ∀ c, combine bytes lens (some t) = ok (.Ok c) →
        c.secret.val = secret.val ⦄ :=
  KeyshareCode.shamir_corrupted_proof secret coeffs t n hvalid hsize

/-- **Fewer than `t` shares reveal nothing.** For any set `J` of fewer than
`t` share indices, and any two secrets `s` and `s'`, every possible view `v`
of those shares arises from exactly as many choices of the coefficient bytes
under `s` as under `s'`. So with uniformly random coefficients, the shares in
`J` have the same distribution whatever the secret is. -/
theorem shamir_secrecy (L : Nat) (t n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hC : L * (t.val - 1) ≤ Usize.max) (hvalid : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255)
    (hsize : L + 2 ≤ Usize.max) (hJ : ∀ j ∈ J, j < n.val) (hJt : J.length < t.val)
    (s s' : List.Vector U8 L) (v : List (List U8)) :
    count (shamirView L t n J hL hC) s v = count (shamirView L t n J hL hC) s' v :=
  KeyshareCode.PerfectlySecret.card_eq
    (KeyshareCode.shamir_view_perfect L t n J hL hC hvalid hsize hJ hJt) s s' v

/-- **Fewer than `t` shares reveal nothing, with a real generator.** Let the
secret and the coefficients come from a generator, jointly distributed as
`ν`. For any test `D` (which may also look at the secret), the probability
that `D` accepts the real shares differs from the probability that it accepts
shares of a fixed dummy secret `s₀` (with the same coefficients) by at most
the advantage of two tests in telling the generator from uniform. Those
tests are `D` run on `split_shamir`'s output. -/
theorem shamir_secrecy_rng (L : Nat) (t n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hC : L * (t.val - 1) ≤ Usize.max) (hvalid : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255)
    (hsize : L + 2 ≤ Usize.max) (hJ : ∀ j ∈ J, j < n.val) (hJt : J.length < t.val)
    (ν : ProbDist (List.Vector U8 L × List.Vector U8 (L * (t.val - 1))))
    (D : List.Vector U8 L → List (List U8) → Bool) (s₀ : List.Vector U8 L) :
    |ν.prob (fun p => D p.1 (shamirView L t n J hL hC p.1 p.2)) -
        ν.prob (fun p => D p.1 (shamirView L t n J hL hC s₀ p.2))| ≤
      ν.adv (fun p => D p.1 (shamirView L t n J hL hC p.1 p.2)) +
        ν.adv (fun p => D p.1 (shamirView L t n J hL hC s₀ p.2)) :=
  KeyshareCode.simulate_le (KeyshareCode.shamir_view_perfect L t n J hL hC hvalid hsize hJ hJt) ν D s₀

/-! ## XOR (n-of-n) sharing

`split_xor secret randoms n` splits `secret` into `n` shares, all of which are
needed. `randoms` must hold `(n - 1) · secret.length` uniformly random bytes.
-/

/-- **Shape.** With `n ≥ 1` and the right amount of randomness, `split_xor`
returns `n` shares, each a header byte `0` followed by as many bytes as the
secret. Otherwise it returns an error. It never panics. -/
theorem split_xor_shape (secret randoms : Slice U8) (n : Usize)
    (hsize : secret.length + 1 ≤ Usize.max) (hover : (n.val - 1) * secret.length ≤ Usize.max) :
    split_xor secret randoms n ⦃ r =>
      match r with
      | .Ok shares => (1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length) ∧
          (shareList shares).length = n.val ∧
          ∀ j < n.val, ((shareList shares).getD j []).length = secret.length + 1 ∧
            (((shareList shares).getD j []).take 1).map (·.val) = [0]
      | .Err _ => ¬ (1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length) ⦄ :=
  KeyshareCode.split_xor_shape_proof secret randoms n hsize hover

/-- **All `n` shares recover the secret.** With valid parameters, `split_xor`
succeeds, and all `n` shares, in any order, combine to exactly the secret. -/
theorem xor_round_trip (secret randoms : Slice U8) (n : Usize)
    (hvalid : 1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length)
    (hsize : secret.length + 1 ≤ Usize.max) :
    split_xor secret randoms n ⦃ r => ∃ shares, r = .Ok shares ∧
      ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → J.length = n.val →
      ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens (pick (shareList shares) J) →
      ∀ thr : Option Usize, (∀ t, thr = some t → t.val ≤ n.val) →
        combine bytes lens thr ⦃ res => ∃ c, res = .Ok c ∧
          c.secret.val = secret.val ∧ c.bad_shares.val = [] ⦄ ⦄ :=
  KeyshareCode.xor_round_trip_proof secret randoms n hvalid hsize

/-- **Missing any one share reveals nothing.** For any set `J` of share
indices that leaves out at least one share, every view arises from exactly
as many choices of the random bytes under any two secrets. -/
theorem xor_secrecy (L : Nat) (n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hR : (n.val - 1) * L ≤ Usize.max) (hn : 1 ≤ n.val) (hsize : L + 1 ≤ Usize.max)
    (hJ : ∀ j ∈ J, j < n.val) (hmiss : ∃ i < n.val, i ∉ J)
    (s s' : List.Vector U8 L) (v : List (List U8)) :
    count (xorView L n J hL hR) s v = count (xorView L n J hL hR) s' v :=
  KeyshareCode.PerfectlySecret.card_eq
    (KeyshareCode.xor_view_perfect L n J hL hR hn hsize hJ hmiss) s s' v

/-- **Missing any one share reveals nothing, with a real generator.** As
`shamir_secrecy_rng`, for XOR sharing. -/
theorem xor_secrecy_rng (L : Nat) (n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hR : (n.val - 1) * L ≤ Usize.max) (hn : 1 ≤ n.val) (hsize : L + 1 ≤ Usize.max)
    (hJ : ∀ j ∈ J, j < n.val) (hmiss : ∃ i < n.val, i ∉ J)
    (ν : ProbDist (List.Vector U8 L × List.Vector U8 ((n.val - 1) * L)))
    (D : List.Vector U8 L → List (List U8) → Bool) (s₀ : List.Vector U8 L) :
    |ν.prob (fun p => D p.1 (xorView L n J hL hR p.1 p.2)) -
        ν.prob (fun p => D p.1 (xorView L n J hL hR s₀ p.2))| ≤
      ν.adv (fun p => D p.1 (xorView L n J hL hR p.1 p.2)) +
        ν.adv (fun p => D p.1 (xorView L n J hL hR s₀ p.2)) :=
  KeyshareCode.simulate_le (KeyshareCode.xor_view_perfect L n J hL hR hn hsize hJ hmiss) ν D s₀

/-! ## The error-correcting line code

`fec::encode payload k p` writes the payload as lines of 20 bytes, in blocks
of `k` data lines plus `p` parity lines (see `Defs.lean`). `fec::decode` takes
all the lines and a flag per line saying whether it was read (lines whose
checksum failed, or that were skipped, are not read).
-/

open keyshare_core.fec (encode decode)

/-- **Missing lines are recovered.** With a valid layout, `encode` returns the
lines; and if, in every block, at least as many lines were read as the block
has data lines, and every read line is the line `encode` wrote (lines that
were not read can hold anything), `decode` returns exactly the payload and
reports no corrections. -/
theorem fec_round_trip (payload : Slice U8) (k p : Usize)
    (hlay : 0 < payload.length ∧ 0 < k.val ∧ k.val + p.val ≤ 255)
    (hsize : 256 * (payload.length + 20) ≤ Usize.max) :
    encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      lines.val.length = totalLines payload.length k.val p.val * 20 ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        recv.length = totalLines payload.length k.val p.val * 20 →
        present.length = totalLines payload.length k.val p.val →
        (∀ i < totalLines payload.length k.val p.val, present.val.getD i false = true →
          lineAt recv.val i = lineAt lines.val i) →
        (∀ b < numBlocks payload.length k.val,
          blockData payload.length k.val b ≤ readIn present.val payload.length k.val p.val b) →
        decode recv present (Slice.len payload) k p ⦃ res =>
          ∃ d, res = .Ok d ∧ d.payload.val = payload.val ∧ d.corrected.val = [] ⦄ ⦄ :=
  KeyshareCode.fec_round_trip_proof payload k p hlay hsize

/-- **Wrong lines never give a wrong payload.** If, in every block, at most
half the surplus of read lines (read lines minus data lines) differs from
what `encode` wrote, then any payload `decode` returns is the original.

(Wrong lines are ones whose 20-bit checksum matched by chance. Whether
`decode` succeeds in that case depends on Berlekamp–Welch finding the
polynomial, which is tested but not proved.) -/
theorem fec_corrupted (payload : Slice U8) (k p : Usize)
    (hlay : 0 < payload.length ∧ 0 < k.val ∧ k.val + p.val ≤ 255)
    (hsize : 256 * (payload.length + 20) ≤ Usize.max) :
    encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        (∀ b < numBlocks payload.length k.val,
          wrongLines lines.val recv.val present.val payload.length k.val p.val b ≤
            (readIn present.val payload.length k.val p.val b - blockData payload.length k.val b) / 2) →
        ∀ d, decode recv present (Slice.len payload) k p = ok (.Ok d) →
          d.payload.val = payload.val ⦄ :=
  KeyshareCode.fec_corrupted_proof payload k p hlay hsize

/-! ## The encrypted container

`container::seal inst p plaintext material id iv` encrypts with AES-256 in
counter mode and authenticates with HMAC-SHA512, both keyed from the 32 bytes
of key `material`; `id` (5 bytes) and `iv` (16 bytes) are random. `inst p`
supplies the two primitives (RustCrypto, in `src/crypto.rs`). The theorems
hold for any primitives satisfying `PrimitivesOk`.
-/

/-- **Decryption undoes encryption.** -/
theorem container_round_trip {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (plaintext material id iv : Slice U8)
    (hm : material.length = 32) (hid : id.length = 5) (hiv : iv.length = 16)
    (hsize : plaintext.length + 200 ≤ Usize.max) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      keyshare_core.container.open inst p (alloc.vec.Vec.deref c) material ⦃ r =>
        ∃ v, r = .Ok v ∧ v.val = plaintext.val ⦄ ⦄ :=
  KeyshareCode.container_round_trip_proof inst p hp plaintext material id iv hm hid hiv hsize

/-- **Whatever `open` accepts is exactly what `seal` produces.** If `open`
accepts `sealed` under key `material` and returns `v`, then `sealed` is,
byte for byte, `seal` of `v` under `material` with the id and IV written in
`sealed`. So anyone without the key material who gets `open` to accept
anything other than the output of `seal` has produced an HMAC-SHA512 tag of a
new message under a key derived from that material (by HMAC-SHA512 too).
HMAC's unforgeability, a computational assumption not proved here, says
they can't. -/
theorem container_canonical {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (sealed material : Slice U8) (v : alloc.vec.Vec U8)
    (hsize : sealed.length + 200 ≤ Usize.max)
    (H : keyshare_core.container.open inst p sealed material = ok (.Ok v))
    (plaintext id iv : Slice U8) (hpt : plaintext.val = v.val)
    (hid : id.val = (sealed.val.drop 4).take 5) (hiv : iv.val = (sealed.val.drop 9).take 16) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c => c.val = sealed.val ⦄ :=
  KeyshareCode.container_canonical_proof inst p hp sealed material v hsize H plaintext id iv hpt hid hiv

/-! ## The whole core pipeline -/

/-- **Encrypt, split, combine, decrypt.** Encrypt under key `material`, split
the material into `n` Shamir shares with threshold `t`; then any `t` or more
of the shares, combined, give key material under which the ciphertext
decrypts to the plaintext. -/
theorem pipeline {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (plaintext material id iv coeffs : Slice U8) (t n : Usize)
    (hm : material.length = 32) (hid : id.length = 5) (hiv : iv.length = 16)
    (hsize : plaintext.length + 200 ≤ Usize.max)
    (hvalid : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧ coeffs.length = material.length * (t.val - 1)) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      split_shamir material coeffs t n ⦃ r => ∃ shares, r = .Ok shares ∧
        ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → t.val ≤ J.length →
        ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens (pick (shareList shares) J) →
          combine bytes lens (some t) ⦃ res => ∃ cm, res = .Ok cm ∧
            keyshare_core.container.open inst p (alloc.vec.Vec.deref c) (alloc.vec.Vec.deref cm.secret) ⦃ o =>
              ∃ v, o = .Ok v ∧ v.val = plaintext.val ⦄ ⦄ ⦄ ⦄ :=
  KeyshareCode.pipeline_proof inst p hp plaintext material id iv coeffs t n hm hid hiv hsize hvalid

/-! ## The printed text format

`text::encode inst hash h payload` prints a file: the header line (what the
file holds, its id, the layout, and a 20-bit checksum), then the lines that
`fec::encode` makes, each as its number, 32 base32 characters and a 4-character
checksum of the header, the number and the line, with an empty line between
blocks, then the header line again. The file is returned as its lines one
after another (`bytes`), with their lengths (`lens`). `inst hash` supplies
SHA-512 (RustCrypto, in `src/crypto.rs`); the theorems hold for any hash
satisfying `HashOk`.
-/

/-- **A header line reads back as the header.** -/
theorem header_round_trip {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)
    (hh : HashOk inst hash) (h : keyshare_core.text.Header)
    (hv : keyshare_core.text.header_valid h = ok true) :
    keyshare_core.text.render_header inst hash h ⦃ r =>
      keyshare_core.text.parse_header inst hash (alloc.vec.Vec.deref r) ⦃ res => res = .Ok h ⦄ ⦄ :=
  KeyshareCode.header_round_trip_proof inst hash hh h hv

/-- **A printed file reads back, from any lines that keep enough of it.**
`encode` prints the file as the lines `out`. Give `decode` any lines `input`
(as `inB` and `inL`) such that
* each line is empty, a comment (starting with `#`), or a line of `out` —
  in any order, with any repeats;
* the header line (`out`'s first line) is among them;
* in each block, at least as many of its numbered lines are among them as
  the block has data lines (`keptIn`; `numberedAt` gives where numbered line
  `i` is in `out`).

Then `decode` returns the header and the payload. -/
theorem text_round_trip {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)
    (hh : HashOk inst hash) (h : keyshare_core.text.Header) (payload : Slice U8)
    (hv : keyshare_core.text.header_valid h = ok true) (hpl : payload.length = h.bytes.val)
    (hsize : 1280 * (h.bytes.val + 20) + 400 ≤ Usize.max) :
    keyshare_core.text.encode inst hash h payload ⦃ r =>
      ∃ (bytes : alloc.vec.Vec U8) (lens : alloc.vec.Vec Usize) (out : List (List U8)),
      r = some (bytes, lens) ∧ bytes.val = out.flatten ∧ lens.val.map (·.val) = out.map List.length ∧
      ∀ (input : List (List U8)) (inB : Slice U8) (inL : Slice Usize),
        inB.val = input.flatten → inL.val.map (·.val) = input.map List.length →
        2 * inB.length + 2 ≤ Usize.max →
        (∀ l ∈ input, l = [] ∨ l.head? = some 35#u8 ∨ l ∈ out) →
        out.getD 0 [] ∈ input →
        (∀ b < numBlocks h.bytes.val h.k.val,
          blockData h.bytes.val h.k.val b ≤ keptIn out input h.bytes.val h.k.val h.p.val b) →
        keyshare_core.text.decode inst hash inB inL ⦃ res =>
          ∃ d, res = .Ok d ∧ d.header = h ∧ d.fec.payload.val = payload.val ⦄ ⦄ :=
  KeyshareCode.text_round_trip_proof inst hash hh h payload hv hpl hsize

end KeyshareSpec

/-! ## Axiom check

Fails the build if a theorem above depends on `sorry` or on an axiom other
than Lean's standard three (`propext`, `Classical.choice`, `Quot.sound`) and
the `native_decide` checks over all bytes: the GF(2^8) laws (`GFCheck/`) and
that the extracted `mul` and `inv` agree with the specification
(`CodeProofs/GF.lean`). -/

open Lean Elab Command in
elab "#assert_trusted " ids:ident* : command => do
  for id in ids do
    let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let axs ← liftCoreM <| Lean.collectAxioms n
    let env ← getEnv
    for a in axs do
      -- A `native_decide` check is an axiom named `<theorem>._native...`,
      -- declared in the module that uses `native_decide`.
      let fromGFCheck := match env.getModuleIdxFor? a with
        | some i =>
          let m := env.header.moduleNames[i.toNat]!
          (`GFCheck).isPrefixOf m || m == `CodeProofs.GF
        | none => false
      let ok := a == ``propext || a == ``Classical.choice || a == ``Quot.sound ||
        (fromGFCheck && (a.toString.splitOn "._native.native_decide").length > 1)
      unless ok do
        throwError "{n} depends on the axiom {a}"
    logInfo m!"{n}: {axs.size} axioms, all standard or GF(2^8) table checks"

#assert_trusted KeyshareSpec.split_shamir_shape KeyshareSpec.shamir_round_trip
  KeyshareSpec.shamir_corrupted KeyshareSpec.shamir_secrecy KeyshareSpec.shamir_secrecy_rng
  KeyshareSpec.split_xor_shape KeyshareSpec.xor_round_trip KeyshareSpec.xor_secrecy
  KeyshareSpec.xor_secrecy_rng KeyshareSpec.fec_round_trip KeyshareSpec.fec_corrupted
  KeyshareSpec.container_round_trip KeyshareSpec.container_canonical KeyshareSpec.pipeline
  KeyshareSpec.header_round_trip KeyshareSpec.text_round_trip
