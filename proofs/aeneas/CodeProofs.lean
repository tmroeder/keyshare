/-
  Theorems about the keyshare-core Rust code, as translated by Aeneas.
  Done: CodeProofs/GF.lean (gf.mul and gf.inv). Planned next (see
  ../README.md): a Lean.Grind.Field instance on bytes from GFCheck; poly.eval
  is horner; lagrange_at is the Lagrange formula; share_at/recover and the XOR
  functions match their specs; Berlekamp-Welch's output satisfies the check.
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
