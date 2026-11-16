/-
  The extracted `gf.mul` and `gf.inv` never fail and compute `mulSpec` and
  `invSpec`. Checked over all inputs with `native_decide`, which runs
  compiled code and adds the axiom `Lean.ofReduceBool`.
-/
import KeyshareCore
import GFSpec

open Aeneas Aeneas.Std

namespace KeyshareCode

/-- A byte of the Rust code as a Lean `UInt8`, and back. -/
def toU8 (a : UInt8) : U8 := ⟨a.toBitVec⟩
def ofU8 (a : U8) : UInt8 := ⟨a.bv⟩

theorem toU8_ofU8 (a : U8) : toU8 (ofU8 a) = a := rfl

theorem reducesTo_ok {α} [BEq α] [LawfulBEq α] {r : Result α} {v : α}
    (h : r.reducesTo v = true) : r = .ok v := by
  unfold Result.reducesTo at h
  split at h
  · rename_i x hx
    have : x = v := by simpa using h
    subst this
    cases r <;> simp_all
  · simp at h

theorem mul_check : ∀ a b : UInt8,
    (keyshare_core.gf.mul (toU8 a) (toU8 b)).reducesTo (toU8 (mulSpec a b)) = true := by
  native_decide

theorem inv_check : ∀ a : UInt8,
    (keyshare_core.gf.inv (toU8 a)).reducesTo (toU8 (invSpec a)) = true := by
  native_decide

/-- `gf::mul` never fails and is `mulSpec`. -/
theorem gf_mul_eq (a b : U8) :
    keyshare_core.gf.mul a b = .ok (toU8 (mulSpec (ofU8 a) (ofU8 b))) := by
  have := reducesTo_ok (mul_check (ofU8 a) (ofU8 b))
  rwa [toU8_ofU8, toU8_ofU8] at this

/-- `gf::inv` never fails and is `invSpec`. -/
theorem gf_inv_eq (a : U8) :
    keyshare_core.gf.inv a = .ok (toU8 (invSpec (ofU8 a))) := by
  have := reducesTo_ok (inv_check (ofU8 a))
  rwa [toU8_ofU8] at this

end KeyshareCode
