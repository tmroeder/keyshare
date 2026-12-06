/-
  # What keyshare's core code is proved to do

  This file and `KeyshareSpec/Defs.lean` are the parts to review. Read
  `Defs.lean` first: it builds up, one short definition at a time, the
  words these theorems are written in (`ShamirInputs`, `ForEachChoice`,
  `Recovers`, `EnoughRead`, ...). Each theorem below is then a sentence in
  those words about the Rust functions in `core/src/`, as translated to Lean
  by Aeneas: `split_shamir`, `split_xor` and `combine` (secret sharing),
  `fec::encode` and `fec::decode` (the error-correcting line code of the
  printed format), `text::encode` and `text::decode` (the printed format
  itself), `text::rebuild_line` (the code within each printed line, which
  corrects typos), and `container::seal` and `container::open` (the
  encrypted file).

  The proofs live elsewhere (`CodeProofs/`); Lean checks that they prove
  exactly these statements. At the end, the build fails if any of these
  theorems depends on an unproved assumption (`sorry`) or on any axiom other
  than Lean's three standard ones and the exhaustive GF(2^8) and GF(2^10)
  table checks.

  Hypotheses named `hfit` say that a size fits in a `usize` (`Fits`); they
  only rule out inputs bigger than 2^64 bytes.

  ## What is trusted

  * Aeneas and Charon translate the Rust code faithfully (and rustc compiles
    it faithfully).
  * Lean's kernel, and the compiled evaluation behind `native_decide`, used
    once per GF(2^8) law (associativity of multiplication, and so on) to
    check it over all 256 or 65536 or 16777216 byte combinations, and
    likewise for the GF(2^10) laws and the extracted GF(2^10) `mul` and
    `inv` over all 1024 or 1048576 pairs of elements.
  * `Usize.max` is 2^64 - 1: keyshare runs on 64-bit targets.
  * AES-256, HMAC-SHA512 and SHA-512 (RustCrypto): only that they return
    16, 64 and 64 bytes (`PrimitivesOk`, `HashOk`) for the theorems below;
    the cryptographic strength of AES and HMAC for confidentiality and
    integrity.
  * The thin layer in `src/` that is not proved: reading `/dev/urandom` into
    the randomness buffers (`src/sharing.rs`), file I/O, splitting a file
    into lines and the `#` instruction comments (`src/armor.rs`), the
    command line and recovery wizard (`src/cli.rs`, `src/recover.rs`), the
    browser page's JavaScript (`web/`), and the reading of Go-version files
    (`src/gocompat.rs`).
-/
import CodeProofs.Readable
import CodeProofs.TextTypo
import KeyshareSpec.Defs

open Aeneas Aeneas.Std Result
open KeyshareSpec

namespace KeyshareSpec

open keyshare_core.sharing (split_shamir split_xor combine)

/-! ## Shamir (t-of-n) sharing

`split_shamir secret coeffs t n` splits `secret` into `n` shares, any `t` of
which recover it. `coeffs` is the randomness (the caller reads it from
`/dev/urandom`).
-/

/-- **Shape.** `split_shamir` succeeds exactly when its inputs are valid
(`ShamirInputs`), and then share `j` is the header `[1, j + 1]` followed by
as many bytes as the secret. It never panics. -/
theorem split_shamir_shape (secret coeffs : Slice U8) (t n : Usize)
    (hfit : Fits (secret.length + 2)) (hfit' : Fits (secret.length * (t.val - 1))) :
    split_shamir secret coeffs t n ⦃ r =>
      SucceedsIff (ShamirInputs secret coeffs t n)
        (fun shares => Shaped (shareList shares) n.val (fun j => [1, j + 1]) secret.length) r ⦄ :=
  KeyshareCode.Readable.split_shamir_shape secret coeffs t n hfit hfit'

/-- **Any `t` shares recover the secret.** With valid inputs, `split_shamir`
returns shares such that any `t` or more of them recover the secret, whether
`combine` is told the threshold or not (shares from the Go version carry no
threshold). -/
theorem shamir_round_trip (secret coeffs : Slice U8) (t n : Usize)
    (hin : ShamirInputs secret coeffs t n) (hfit : Fits (secret.length + 2)) :
    ReturnsShares (split_shamir secret coeffs t n) (fun shares =>
      ForEachChoice t.val n.val shares (fun chosen =>
        Recovers chosen (some t) secret ∧ Recovers chosen none secret)) :=
  KeyshareCode.Readable.shamir_round_trip secret coeffs t n hin hfit

/-- **Corrupted shares never give a wrong secret.** Take any `t` or more of
the shares, and alter at most half of the surplus (number taken minus `t`).
If `combine` then returns a secret, it is the right one.

(Whether `combine` succeeds in that case depends on Berlekamp–Welch finding
the polynomial, which is tested but not proved; with no altered shares it
always succeeds, by `shamir_round_trip`.) -/
theorem shamir_corrupted (secret coeffs : Slice U8) (t n : Usize)
    (hin : ShamirInputs secret coeffs t n) (hfit : Fits (secret.length + 2)) :
    ReturnsShares (split_shamir secret coeffs t n) (fun shares =>
      ForEachChoice t.val n.val shares (fun sent =>
        ∀ recv, AlteredAtMost ((sent.length - t.val) / 2) recv sent →
          NeverWrong recv (some t) secret)) :=
  KeyshareCode.Readable.shamir_corrupted secret coeffs t n hin hfit

/-- **Fewer than `t` shares reveal nothing.** The view of any fewer than `t`
shares of an `L`-byte secret is perfectly hiding. -/
theorem shamir_secrecy (L : Nat) (t n : Usize) (J : List Nat) (hL : Fits L)
    (hC : Fits (L * (t.val - 1))) (hfit : Fits (L + 2))
    (hvalid : ValidThreshold t n) (hJ : TooFew J t.val n.val) :
    PerfectlyHides (shamirView L t n J hL hC) :=
  KeyshareCode.Readable.shamir_secrecy L t n J hL hC hvalid hfit hJ

/-- **Fewer than `t` shares reveal nothing, with a real generator.** -/
theorem shamir_secrecy_rng (L : Nat) (t n : Usize) (J : List Nat) (hL : Fits L)
    (hC : Fits (L * (t.val - 1))) (hfit : Fits (L + 2))
    (hvalid : ValidThreshold t n) (hJ : TooFew J t.val n.val) :
    HidesWithGenerator (shamirView L t n J hL hC) :=
  KeyshareCode.Readable.shamir_secrecy_rng L t n J hL hC hvalid hfit hJ

/-! ## XOR (n-of-n) sharing

`split_xor secret randoms n` splits `secret` into `n` shares, all of which are
needed. `randoms` is the randomness.
-/

/-- **Shape.** `split_xor` succeeds exactly when its inputs are valid
(`XorInputs`), and then each share is the header `[0]` followed by as many
bytes as the secret. It never panics. -/
theorem split_xor_shape (secret randoms : Slice U8) (n : Usize)
    (hfit : Fits (secret.length + 1)) (hfit' : Fits ((n.val - 1) * secret.length)) :
    split_xor secret randoms n ⦃ r =>
      SucceedsIff (XorInputs secret randoms n)
        (fun shares => Shaped (shareList shares) n.val (fun _ => [0]) secret.length) r ⦄ :=
  KeyshareCode.Readable.split_xor_shape secret randoms n hfit hfit'

/-- **All `n` shares recover the secret.** With valid inputs, `split_xor`
returns shares such that all of them, in any order, recover the secret,
whether `combine` is told no threshold or any threshold up to `n`. -/
theorem xor_round_trip (secret randoms : Slice U8) (n : Usize)
    (hin : XorInputs secret randoms n) (hfit : Fits (secret.length + 1)) :
    ReturnsShares (split_xor secret randoms n) (fun shares =>
      ForEachChoice n.val n.val shares (fun chosen =>
        Recovers chosen none secret ∧ ∀ t : Usize, t.val ≤ n.val → Recovers chosen (some t) secret)) :=
  KeyshareCode.Readable.xor_round_trip secret randoms n hin hfit

/-- **Missing any one share reveals nothing.** -/
theorem xor_secrecy (L : Nat) (n : Usize) (J : List Nat) (hL : Fits L)
    (hR : Fits ((n.val - 1) * L)) (hfit : Fits (L + 1))
    (hn : 1 ≤ n.val) (hJ : MissesOne J n.val) :
    PerfectlyHides (xorView L n J hL hR) :=
  KeyshareCode.Readable.xor_secrecy L n J hL hR hn hfit hJ

/-- **Missing any one share reveals nothing, with a real generator.** -/
theorem xor_secrecy_rng (L : Nat) (n : Usize) (J : List Nat) (hL : Fits L)
    (hR : Fits ((n.val - 1) * L)) (hfit : Fits (L + 1))
    (hn : 1 ≤ n.val) (hJ : MissesOne J n.val) :
    HidesWithGenerator (xorView L n J hL hR) :=
  KeyshareCode.Readable.xor_secrecy_rng L n J hL hR hn hfit hJ

/-! ## The error-correcting line code

`fec::encode payload k p` writes the payload as lines of 20 bytes, in blocks
of `k` data lines plus `p` parity lines (`Layout` in `Defs.lean`).
`fec::decode` takes all the lines and a flag per line saying whether it was
read (lines whose checksum failed, or that were skipped, are not read).
-/

open keyshare_core.fec (encode decode)

/-- **Missing lines are recovered.** With a valid layout, `encode` returns the
lines; and if every line that was read is correct, and each block has enough
lines read, `decode` returns exactly the payload and reports no
corrections. -/
theorem fec_round_trip (payload : Slice U8) (k p : Usize)
    (hlay : (fecLayout payload k p).Valid) (hfit : Fits (256 * (payload.length + 20))) :
    let L := fecLayout payload k p
    encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      lines.val.length = totalLines L.bytes L.k L.p * 20 ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        recv.length = totalLines L.bytes L.k L.p * 20 →
        present.length = totalLines L.bytes L.k L.p →
        ReadCorrectly L lines.val recv.val present.val →
        EnoughRead L present.val →
        decode recv present (Slice.len payload) k p ⦃ res =>
          ∃ d, res = .Ok d ∧ d.payload.val = payload.val ∧ d.corrected.val = [] ⦄ ⦄ :=
  KeyshareCode.Readable.fec_round_trip payload k p hlay hfit

/-- **Wrong lines never give a wrong payload.** If few enough of the lines
read are wrong in each block, any payload `decode` returns is the original.

(Wrong lines are ones whose 30-bit checksum matched by chance. Whether
`decode` succeeds in that case depends on Berlekamp–Welch finding the
polynomial, which is tested but not proved.) -/
theorem fec_corrupted (payload : Slice U8) (k p : Usize)
    (hlay : (fecLayout payload k p).Valid) (hfit : Fits (256 * (payload.length + 20))) :
    let L := fecLayout payload k p
    encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        FewWrongInEachBlock L lines.val recv.val present.val →
        ∀ d, decode recv present (Slice.len payload) k p = ok (.Ok d) →
          d.payload.val = payload.val ⦄ :=
  KeyshareCode.Readable.fec_corrupted payload k p hlay hfit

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
    (hfit : Fits (plaintext.length + 200)) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      OpensTo inst p (alloc.vec.Vec.deref c) material plaintext.val ⦄ :=
  KeyshareCode.Readable.container_round_trip inst p hp plaintext material id iv hm hid hiv hfit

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
    (hfit : Fits (sealed.length + 200))
    (H : keyshare_core.container.open inst p sealed material = ok (.Ok v))
    (plaintext id iv : Slice U8) (hpt : plaintext.val = v.val)
    (hid : id.val = (sealed.val.drop 4).take 5) (hiv : iv.val = (sealed.val.drop 9).take 16) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c => c.val = sealed.val ⦄ :=
  KeyshareCode.container_canonical_proof inst p hp sealed material v hfit H plaintext id iv hpt hid hiv

/-! ## The whole core pipeline -/

/-- **Encrypt, split, combine, decrypt.** Encrypt under key `material`, and
split the material into `n` Shamir shares with threshold `t`; then any `t` or
more of the shares combine to key material under which the ciphertext opens
to the plaintext. -/
theorem pipeline {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (plaintext material id iv coeffs : Slice U8) (t n : Usize)
    (hm : material.length = 32) (hid : id.length = 5) (hiv : iv.length = 16)
    (hfit : Fits (plaintext.length + 200)) (hin : ShamirInputs material coeffs t n) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      ReturnsShares (split_shamir material coeffs t n) (fun shares =>
        ForEachChoice t.val n.val shares (fun chosen =>
          CombinesTo chosen (some t) (fun cm =>
            OpensTo inst p (alloc.vec.Vec.deref c) (alloc.vec.Vec.deref cm.secret) plaintext.val))) ⦄ :=
  KeyshareCode.Readable.pipeline inst p hp plaintext material id iv coeffs t n hm hid hiv hfit hin

/-! ## The printed text format

`text::encode inst hash h payload` prints a file: the header line (what the
file holds, its id, the layout, and a 20-bit checksum), then the lines that
`fec::encode` makes, each as its number, 32 base32 characters, a 6-character
(30-bit) checksum of the header, the number and the line, a `|` and 24 spare
characters, with an empty line between blocks, then the header line again. `inst hash` supplies SHA-512 (RustCrypto,
in `src/crypto.rs`); the theorems hold for any hash satisfying `HashOk`.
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
that contain only lines of `out` (in any order, with any repeats, plus empty
lines and comments), that include the header line (`out`'s first line), and
that keep enough lines of each block. Then `decode` returns the header and
the payload. -/
theorem text_round_trip {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)
    (hh : HashOk inst hash) (h : keyshare_core.text.Header) (payload : Slice U8)
    (hv : keyshare_core.text.header_valid h = ok true) (hpl : payload.length = h.bytes.val)
    (hfit : Fits (1280 * (h.bytes.val + 20) + 400)) :
    let L := layoutOf h
    keyshare_core.text.encode inst hash h payload ⦃ r =>
      ∃ (bytes : alloc.vec.Vec U8) (lens : alloc.vec.Vec Usize) (out : List (List U8)),
      r = some (bytes, lens) ∧ Joined bytes.val lens.val out ∧
      ∀ (input : List (List U8)) (inB : Slice U8) (inL : Slice Usize),
        Joined inB.val inL.val input → Fits (2 * inB.length + 2) →
        OnlyLinesOf out input → out.getD 0 [] ∈ input → EnoughKept L out input →
        keyshare_core.text.decode inst hash inB inL ⦃ res =>
          ∃ d, res = .Ok d ∧ d.header = h ∧ d.fec.payload.val = payload.val ⦄ ⦄ :=
  KeyshareCode.Readable.text_round_trip inst hash hh h payload hv hpl hfit

/-- **Typos within a line are corrected, never into a wrong line.**
`line_chars` gives the 38 characters of line `index` (its 20 bytes in base32
and its 30-bit checksum) and its 24 spare characters. Every two characters
are a symbol of a Reed–Solomon code over GF(2^10). Type the first 38 to 62
of these 62 characters, from the alphabet, with at most (spare symbols typed)
/ 2 symbols wrong. If `rebuild_line` returns a line, it is the original
bytes, with the line's checksum.

(Whether it returns one depends on Berlekamp–Welch finding the polynomial,
which is tested but not proved.) -/
theorem typos_in_a_line {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)
    (hh : HashOk inst hash) (h : keyshare_core.text.Header)
    (hv : keyshare_core.text.header_valid h = ok true) (index : Usize)
    (line : Slice U8) (hl : line.length = 20) (printed : alloc.vec.Vec U8 × alloc.vec.Vec U8)
    (hp : keyshare_core.text.line_chars inst hash h index line = ok printed)
    (typed : Slice U8) (halpha : ∀ c ∈ typed.val, c ∈ base32Alphabet)
    (herr : symbolErrors (printed.1.val ++ printed.2.val) typed.val ≤ (typed.length / 2 - 19) / 2)
    (l : alloc.vec.Vec U8) (w : U32)
    (hr : keyshare_core.text.rebuild_line typed = ok (some (l, w))) :
    l.val = line.val ∧ keyshare_core.text.line_check inst hash h index line = ok w :=
  KeyshareCode.typos_in_a_line_proof inst hash hh h hv index line hl printed hp typed halpha herr l w hr

end KeyshareSpec

/-! ## Axiom check

Fails the build if a theorem above depends on `sorry` or on an axiom other
than Lean's standard three (`propext`, `Classical.choice`, `Quot.sound`) and
the `native_decide` checks over all bytes: the GF(2^8) and GF(2^10) laws
(`GFCheck/`) and that the extracted `mul` and `inv` of each field agree with
the specification (`CodeProofs/GF.lean`, `CodeProofs/GF10.lean`). -/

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
          (`GFCheck).isPrefixOf m || m == `CodeProofs.GF || m == `CodeProofs.GF10
        | none => false
      let ok := a == ``propext || a == ``Classical.choice || a == ``Quot.sound ||
        (fromGFCheck && (a.toString.splitOn "._native.native_decide").length > 1)
      unless ok do
        throwError "{n} depends on the axiom {a}"
    logInfo m!"{n}: {axs.size} axioms, all standard or GF table checks"

#assert_trusted KeyshareSpec.split_shamir_shape KeyshareSpec.shamir_round_trip
  KeyshareSpec.shamir_corrupted KeyshareSpec.shamir_secrecy KeyshareSpec.shamir_secrecy_rng
  KeyshareSpec.split_xor_shape KeyshareSpec.xor_round_trip KeyshareSpec.xor_secrecy
  KeyshareSpec.xor_secrecy_rng KeyshareSpec.fec_round_trip KeyshareSpec.fec_corrupted
  KeyshareSpec.container_round_trip KeyshareSpec.container_canonical KeyshareSpec.pipeline
  KeyshareSpec.header_round_trip KeyshareSpec.text_round_trip KeyshareSpec.typos_in_a_line
