/-
  Theorems about the keyshare-core Rust code, as translated by Aeneas
  (KeyshareCore). Every function in the crate is covered:

  * GF        gf.mul, gf.inv never fail and equal GFSpec (native_decide).
  * Field     GF8 (bytes with XOR, mulSpec, invSpec) is a Lean.Grind.Field.
  * Poly      poly.eval is Horner evaluation.
  * Lagrange  poly.dot, poly.lagrange_at, poly.interpolate_at (index form).
  * Bridge    interpolate_correct: interpolation returns f(x), via V2.
  * Shamir    share_at_spec, recover_correct, recover_shares.
  * Xor       last_share_spec, combine_spec, xor_round_trip.
  * BW        disagreements_spec, bw_sound, berlekamp_welch_correct.
  * GF10, Field10, Poly10, LineCode: the same for GF(2^10) and the code
              within each printed line (linecode.spares, linecode.rebuild).

  CodeProofs/Security (library `Security`, uses Mathlib) joins these to the
  secrecy theorems: share_at_perfect, last_share_perfect, and the
  equal-distribution corollaries.
-/
import KeyshareCore
import V2
import CodeProofs.GF
import CodeProofs.Field
import CodeProofs.Poly
import CodeProofs.Lagrange
import CodeProofs.Bridge
import CodeProofs.Shamir
import CodeProofs.Xor
import CodeProofs.BW
import CodeProofs.GF10
import CodeProofs.Field10
import CodeProofs.Poly10
import CodeProofs.LineCode
