/-
  Theorems about the keyshare-core Rust code, as translated by Aeneas.

  This file is the place for the code-level proofs. Each theorem says that an
  extracted function computes what its V2 counterpart describes, so the V2
  theorems apply to the code. Planned, in order (see ../README.md):

  1. `gf.mul` and `gf.inv` never fail and implement multiplication and
     inversion in GF(2^8) mod 0x11d; with that, `u8` with these operations is
     an instance of `Lean.Grind.Field`, so all of V2 applies to bytes.
  2. `poly.eval` is `Keyshare.horner`, and `poly.dot` is the dot product.
  3. `poly.lagrange_at xs x` gives the Lagrange basis values, so
     `poly.interpolate_at` is `KeyshareV2.lagrange` (then `lagrange_correct`).
  4. `shamir.share_at` is `Keyshare.shareAt` byte by byte, and
     `shamir.recover` returns the secret from any t shares (`shamir_recover`).
  5. `xor.last_share` and `xor.combine` match `xorShares` and `xor_recover`.
  6. Whatever `poly.berlekamp_welch` returns has degree < k and disagrees with
     at most (n - k) / 2 points, so `berlekamp_welch_output_correct` applies.
-/
import KeyshareCore
import V2
