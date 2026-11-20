/-
  # What keyshare's secret sharing code is proved to do

  This file and `KeyshareSpec/Defs.lean` are the parts to review. Each
  theorem below is a statement about the Rust functions in
  `core/src/sharing.rs`, as translated to Lean by Aeneas: `split_shamir`,
  `split_xor` and `combine`. The proofs live elsewhere (`CodeProofs/`); Lean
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
  * The thin layer in `src/` that is not proved: reading `/dev/urandom` into
    the randomness buffers (`src/sharing.rs`), file I/O, the printed format,
    and the encryption of the file under the shared key.
-/
import CodeProofs.Top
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
  KeyshareSpec.xor_secrecy_rng
