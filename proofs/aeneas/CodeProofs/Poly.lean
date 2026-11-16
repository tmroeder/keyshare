/-
  The extracted polynomial code computes the V2 mathematics over GF8.
-/
import KeyshareCore
import CodeProofs.GF
import CodeProofs.Field

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare

namespace KeyshareCode

/-- A byte of the Rust code as an element of GF(2^8). -/
def toGF (a : U8) : GF8 := ⟨ofU8 a⟩
/-- A slice of bytes as a list of field elements. -/
def gfList (l : List U8) : List GF8 := l.map toGF

theorem toGF_xor (a b : U8) : toGF (a ^^^ b) = toGF a + toGF b := rfl

@[step]
theorem gf_mul_spec (a b : U8) :
    keyshare_core.gf.mul a b ⦃ v => toGF v = toGF a * toGF b ⦄ := by
  rw [gf_mul_eq]; simp; rfl

/-! ### Horner evaluation of a prefix -/

variable {F : Type} [Lean.Grind.Field F]

theorem horner_take_succ : ∀ (l : List F) (i : Nat) (z : F) (h : i < l.length),
    horner (l.take (i + 1)) z = horner (l.take i) z + z ^ i * l[i]
  | a :: t, 0, z, _ => by simp [horner, Semiring.pow_zero]; grind
  | a :: t, i + 1, z, h => by
    have ih := horner_take_succ t i z (by simp at h; omega)
    simp only [List.take_succ_cons, horner, List.getElem_cons_succ] at *
    rw [ih, Semiring.pow_succ]; grind

/-! ### `poly::eval` -/

theorem eval_loop_spec (c : Slice U8) (x acc : U8) (i : Usize) (hi : i.val ≤ c.length) :
    keyshare_core.poly.eval_loop c x acc i ⦃ v =>
      toGF v = horner ((gfList c.val).take i.val) (toGF x) + toGF x ^ i.val * toGF acc ⦄ := by
  unfold keyshare_core.poly.eval_loop
  if h : i > 0#usize then
    simp only [h, ite_true]
    have h0 : 0 < i.val := by scalar_tac
    step as ⟨i1, hi1⟩
    step as ⟨m, hm⟩
    step as ⟨ci, hci⟩
    step as ⟨r, hr⟩
    step with eval_loop_spec c x r i1 (by simp only [Slice.length] at hi ⊢; omega) as ⟨v, hv⟩
    have hr' : r = m ^^^ ci := by scalar_tac
    have hii : i.val = i1.val + 1 := by omega
    have hlen : i1.val < (gfList c.val).length := by
      rw [gfList, List.length_map]; simp only [Slice.length] at hi; omega
    rw [hv, hii, horner_take_succ _ _ _ hlen, hr', toGF_xor, hm, hci, Semiring.pow_succ]
    simp only [gfList, List.getElem_map]
    grind
  else
    simp only [h, ite_false]
    have : i.val = 0 := by scalar_tac
    simp only [this, List.take_zero, horner, Semiring.pow_zero]; grind
termination_by i.val
decreasing_by all_goals scalar_tac

/-- **`poly::eval` is Horner evaluation in GF(2^8).** It never fails, and its
result is `horner` of the coefficients (as field elements) at `x`. -/
@[step]
theorem eval_spec (c : Slice U8) (x : U8) :
    keyshare_core.poly.eval c x ⦃ v => toGF v = horner (gfList c.val) (toGF x) ⦄ := by
  unfold keyshare_core.poly.eval
  step with eval_loop_spec c x 0#u8 (Slice.len c) (by simp) as ⟨v, hv⟩
  rw [hv]
  have : (Slice.len c).val = (gfList c.val).length := by simp [gfList]
  rw [this, List.take_length]
  have h0 : toGF 0#u8 = 0 := rfl
  rw [h0]; ext1; simp [mulSpec_zero]

end KeyshareCode
