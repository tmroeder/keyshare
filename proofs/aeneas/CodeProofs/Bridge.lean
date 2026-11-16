/-
  The index-based Lagrange sum that `poly::interpolate_at` computes equals V2's
  `lagrange`, so V2's `lagrange_correct` applies to the code.
-/
import CodeProofs.Lagrange

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare KeyshareV2

namespace KeyshareCode

theorem sub_eq_add' (a b : GF8) : a - b = a + b := rfl

theorem one_mul' (a : GF8) : 1 * a = a := Semiring.one_mul a

/-! ### Products over indices are `prodSub` over the list with one entry removed -/

theorem prodRange_eq (X : List GF8) (c : GF8) (k n : Nat) : ∀ m, m ≤ n →
    prodRange X (fun y => c + y) k m n =
      prodSub (((List.range' m (n - m)).filter (fun i => i ≠ k)).map (fun i => X.getD i 0)) c := by
  intro m hm
  induction h : n - m generalizing m with
  | zero =>
    rw [prodRange_end _ _ _ _ _ (by omega)]
    simp [show n - m = 0 by omega, prodSub]
  | succ d ih =>
    rw [prodRange_step _ _ _ _ _ (by omega), ih (m + 1) (by omega) (by omega)]
    rw [List.range'_succ]
    by_cases hk : m = k
    · subst hk; simp [one_mul']
    · simp [hk, prodSub, sub_eq_add']

theorem map_getD_range (X : List GF8) :
    (List.range X.length).map (fun i => X.getD i 0) = X := by
  apply List.ext_getElem
  · simp
  · intro i h1 h2; simp [List.getElem?_eq_getElem h2]

theorem filter_range_eraseIdx : ∀ (X : List GF8) (k : Nat),
    ((List.range X.length).filter (fun i => i ≠ k)).map (fun i => X.getD i 0) = X.eraseIdx k
  | [], _ => by simp
  | a :: X, 0 => by
    rw [List.length_cons, List.range_succ_eq_map]
    simp [List.filter_map, Function.comp_def]
    exact map_getD_range X
  | a :: X, k + 1 => by
    rw [List.length_cons, List.range_succ_eq_map]
    simp only [List.filter_cons, List.filter_map, Function.comp_def]
    simp [List.eraseIdx_cons_succ]
    have := filter_range_eraseIdx X k
    simpa [Function.comp_def] using this

theorem prodRange_full (X : List GF8) (c : GF8) (k : Nat) :
    prodRange X (fun y => c + y) k 0 X.length = prodSub (X.eraseIdx k) c := by
  rw [prodRange_eq X c k X.length 0 (Nat.zero_le _), Nat.sub_zero, ← List.range_eq_range',
    filter_range_eraseIdx]

/-! ### V2's Lagrange sum, in index form -/

theorem dotRange_shift (a b : GF8) (A B : List GF8) (j n : Nat) :
    dotRange (a :: A) (b :: B) (j + 1) (n + 1) = dotRange A B j n := by
  induction h : n - j generalizing j with
  | zero => rw [dotRange_end _ _ _ _ (by omega), dotRange_end _ _ _ _ (by omega)]
  | succ d ih =>
    rw [dotRange_step (a :: A) (b :: B) (j + 1) (n + 1) (by omega),
      dotRange_step A B j n (by omega), ih (j + 1) (by omega)]
    simp

/-- The Lagrange term for point `k`, with the other points `others`. -/
def lterm (others : List GF8) (xk z : GF8) : GF8 := prodSub others z * (prodSub others xk)⁻¹

theorem terms_eq : ∀ (X Y pre : List GF8) (z : GF8), X.length = Y.length →
    terms pre (X.zip Y) z = dotRange Y ((List.range X.length).map (fun k =>
      lterm ((pre ++ X).eraseIdx (pre.length + k)) (X.getD k 0) z)) 0 X.length
  | [], [], pre, z, _ => by simp [terms, dotRange_end]
  | x :: X, y :: Y, pre, z, h => by
    have hl : X.length = Y.length := by simpa using h
    rw [List.zip_cons_cons, terms, List.map_fst_zip (by omega), List.length_cons,
      List.range_succ_eq_map, List.map_cons, dotRange_step _ _ 0 _ (by omega), List.map_map,
      dotRange_shift, terms_eq X Y (pre ++ [x]) z hl]
    have e0 : (pre ++ x :: X).eraseIdx (pre.length + 0) = pre ++ X := by
      rw [List.eraseIdx_append_of_length_le (by omega)]; simp
    have ek : ∀ k, (pre ++ x :: X).eraseIdx (pre.length + (k + 1)) =
        (pre ++ [x] ++ X).eraseIdx ((pre ++ [x]).length + k) := by
      intro k; simp [List.append_assoc, Nat.add_comm, Nat.add_left_comm]
    simp only [Function.comp_def, Nat.succ_eq_add_one, ek, e0, lterm, List.getD_cons_succ,
      List.getD_cons_zero, List.getD_cons_zero]
    grind

theorem gfList_length (l : List U8) : (gfList l).length = l.length := by simp [gfList]

/-- **The code's Lagrange sum interpolates.** For distinct points `X`, values
`Y` of a polynomial `f` with at most `X.length` coefficients, the index-form
sum that the code computes equals `f(z)`. -/
theorem lagrange_sum_correct (X Y f : List GF8) (z : GF8) (hlen : X.length = Y.length)
    (hnd : X.Nodup) (hf : f.length ≤ X.length)
    (hpts : ∀ k < X.length, horner f (X.getD k 0) = Y.getD k 0) :
    dotRange Y ((List.range X.length).map (basis X z X.length)) 0 X.length = horner f z := by
  have hb : (List.range X.length).map (basis X z X.length) =
      (List.range X.length).map (fun k =>
        lterm (([] ++ X).eraseIdx (([] : List GF8).length + k)) (X.getD k 0) z) := by
    apply List.map_congr_left; intro k _
    simp only [basis, lterm, List.nil_append, List.length_nil, Nat.zero_add]
    rw [prodRange_full, prodRange_full]
  rw [hb, ← terms_eq X Y [] z hlen]
  show lagrange (X.zip Y) z = horner f z
  apply lagrange_correct (X.zip Y) f
  · rw [List.map_fst_zip (by omega)]; exact hnd
  · simp [List.length_zip]; omega
  · intro p hp
    obtain ⟨k, hk, rfl⟩ := List.mem_iff_getElem.mp hp
    simp only [List.getElem_zip]
    have hk' : k < X.length := by simp [List.length_zip] at hk; omega
    have := hpts k hk'
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some,
      List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some] at this
    exact this

/-- **`poly::interpolate_at` interpolates correctly.** If the points `xs` are
distinct and `ys` are the values at them of a polynomial `f` with at most
`xs.length` coefficients, the extracted code returns `f(x)` (and never fails). -/
theorem interpolate_correct (xs ys : Slice U8) (x : U8) (f : List GF8)
    (hlen : xs.length = ys.length) (hnd : (gfList xs.val).Nodup) (hf : f.length ≤ xs.length)
    (hpts : ∀ k < xs.length,
      horner f ((gfList xs.val).getD k 0) = (gfList ys.val).getD k 0) :
    keyshare_core.poly.interpolate_at xs ys x ⦃ v => toGF v = horner f (toGF x) ⦄ := by
  step with interpolate_at_spec xs ys x as ⟨v, hv⟩
  have hX : (gfList xs.val).length = xs.length := gfList_length _
  have hmin : min ys.length xs.length = xs.length := by omega
  rw [hv, hmin, ← hX]
  exact lagrange_sum_correct _ _ f _ (by simp [gfList_length]; omega) hnd (by omega)
    (by rw [hX]; exact hpts)

end KeyshareCode
