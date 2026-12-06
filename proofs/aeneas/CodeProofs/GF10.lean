/-
  The extracted `gf10.mul` and `gf10.inv` never fail and compute `mulSpec10`
  and `invSpec10`. Both mask their inputs to 10 bits first, so the checks
  (`native_decide`, which adds an axiom per check) run only over values below
  1024.
-/
import KeyshareCore
import GFSpec
import GFCheck

open Aeneas Aeneas.Std

namespace KeyshareCode

/-- A `u16` of the Rust code as a Lean `UInt16`, and back. -/
def toU16 (a : UInt16) : U16 := ⟨a.toBitVec⟩
def ofU16 (a : U16) : UInt16 := ⟨a.bv⟩

theorem toU16_ofU16 (a : U16) : toU16 (ofU16 a) = a := rfl
theorem ofU16_toU16 (a : UInt16) : ofU16 (toU16 a) = a := rfl

theorem reducesTo_ok16 {α} [BEq α] [LawfulBEq α] {r : Result α} {v : α}
    (h : r.reducesTo v = true) : r = .ok v := by
  unfold Result.reducesTo at h
  split at h
  · rename_i x hx
    have : x = v := by simpa using h
    subst this
    cases r <;> simp_all
  · simp at h

theorem gf10_mul_loop_check : (all10 fun x => all10 fun y =>
    (keyshare_core.gf10.mul_loop (toU16 x) (toU16 y) 0#u16 0#i32).reducesTo
      (toU16 (mulCore10 x y))) = true := by
  native_decide

theorem gf10_inv_check : (all10 fun x =>
    (keyshare_core.gf10.inv (toU16 x)).reducesTo (toU16 (invSpec10 x))) = true := by
  native_decide

end KeyshareCode
