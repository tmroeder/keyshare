/-
  `poly::berlekamp_welch` only ever returns a polynomial that passes its own
  check, so (V2's `berlekamp_welch_output_correct`) whatever it returns is the
  original polynomial whenever there are at most (n - k) / 2 errors.
-/
import CodeProofs.Xor

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare KeyshareV2

namespace KeyshareCode

theorem toGF_inj {a b : U8} (h : toGF a = toGF b) : a = b := by
  have : a.bv = b.bv := by
    have h' := congrArg (fun g : GF8 => g.val.toBitVec) h
    simpa [toGF, ofU8] using h'
  cases a; cases b; simp_all

/-- The points as (x, y) pairs of field elements. -/
def pts (xs ys : Slice U8) : List (GF8 × GF8) := (gfList xs.val).zip (gfList ys.val)

theorem disagreements_loop_spec (f xs ys : Slice U8) (wrong j : Usize)
    (hy : xs.length ≤ ys.length) (hj : j.val ≤ xs.length) (hw : wrong.val ≤ j.val) :
    keyshare_core.poly.disagreements_loop f xs ys wrong j ⦃ w =>
      w.val = wrong.val + KeyshareV2.disagreements (gfList f.val) ((pts xs ys).drop j.val) ⦄ := by
  unfold keyshare_core.poly.disagreements_loop
  have hxmax : xs.length ≤ Usize.max := by simp [Slice.length]
  if h : j < Slice.len xs then
    simp only [h, ite_true]
    have hjx : j.val < xs.length := by scalar_tac
    have hpl : j.val < (pts xs ys).length := by
      simp [pts, gfList_length, List.length_zip]; simp [Slice.length] at hjx hy; omega
    step as ⟨xj, hxj⟩
    step as ⟨e, he⟩
    step as ⟨yj, hyj⟩
    have hdrop : (pts xs ys).drop j.val = ((pts xs ys)[j.val]) :: (pts xs ys).drop (j.val + 1) :=
      List.drop_eq_getElem_cons hpl
    have hpj : (pts xs ys)[j.val] = (toGF xj, toGF yj) := by
      simp [pts, gfList, hxj, hyj]
    if hne : e != yj then
      simp only [hne, ite_true]
      step as ⟨w1, hw1⟩
      step as ⟨j1, hj1⟩
      step with disagreements_loop_spec f xs ys w1 j1 hy (by omega) (by omega) as ⟨w, hw'⟩
      rw [hw', hw1, hj1, hdrop, hpj]
      simp only [KeyshareV2.disagreements, List.filter_cons]
      have : (horner (gfList f.val) (toGF xj) != toGF yj) = true := by
        rw [← he]; simp only [bne_iff_ne, ne_eq] at hne ⊢; exact fun h' => hne (toGF_inj h')
      simp only [this, ite_true, List.length_cons]; omega
    else
      simp only [hne, Bool.false_eq_true, ite_false, bind_tc_ok]
      step as ⟨j1, hj1⟩
      step with disagreements_loop_spec f xs ys wrong j1 hy (by omega) (by omega) as ⟨w, hw'⟩
      rw [hw', hj1, hdrop, hpj]
      simp only [KeyshareV2.disagreements, List.filter_cons]
      have : (horner (gfList f.val) (toGF xj) != toGF yj) = false := by
        rw [← he]; simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hne ⊢; simp [hne]
      simp only [this, Bool.false_eq_true, ite_false]
  else
    simp only [h, ite_false, WP.spec_ok]
    have hjx : xs.length ≤ j.val := by scalar_tac
    have : (pts xs ys).drop j.val = [] := by
      apply List.drop_eq_nil_of_le; simp [pts, gfList_length, List.length_zip]
      simp [Slice.length] at hjx; omega
    simp [this, KeyshareV2.disagreements]
termination_by xs.length - j.val
decreasing_by all_goals scalar_tac

/-- **`poly::disagreements`** counts the points where `f` disagrees with the
values, exactly as V2's `disagreements`. -/
@[step]
theorem disagreements_spec (f xs ys : Slice U8) (hy : xs.length ≤ ys.length) :
    keyshare_core.poly.disagreements f xs ys ⦃ w =>
      w.val = KeyshareV2.disagreements (gfList f.val) (pts xs ys) ⦄ := by
  unfold keyshare_core.poly.disagreements
  step with disagreements_loop_spec f xs ys 0#usize 0#usize hy (by simp) (by simp) as ⟨w, hw⟩
  simpa using hw

/-! ### Soundness of `berlekamp_welch` -/

theorem bind_eq_ok {α β} {x : Result α} {g : α → Result β} {v : β}
    (h : (x >>= g) = Result.ok v) : ∃ a, x = Result.ok a ∧ g a = Result.ok v := by
  cases hm : x.match with
  | ok a =>
    have hx : x = Result.ok a := Result.match.isOk.mp hm
    subst hx
    exact ⟨a, rfl, by simpa [bind_tc_eq] using h⟩
  | vis e k =>
    have hx : x = Result.vis e k := Result.match.isVis.mp hm
    subst hx
    rw [bind_tc_eq, bind_vis] at h
    have := congrArg Result.match h
    simp at this
  | div =>
    have hx : x = Result.div := Result.match.isDiv.mp hm
    subst hx
    rw [bind_tc_eq, bind_div] at h
    have := congrArg Result.match h
    simp at this

theorem ok_of_spec {α} {x : Result α} {p : α → Prop} {a : α} (hs : WP.spec x p) (h : x = Result.ok a) :
    p a := by
  subst h; exact (WP.spec_ok a).mp hs

theorem bw_sound (xs ys : Slice U8) (k : Usize) (f : alloc.vec.Vec U8)
    (H : keyshare_core.poly.berlekamp_welch xs ys k = Result.ok (some f)) :
    (gfList f.val).length ≤ k.val ∧
      KeyshareV2.disagreements (gfList f.val) (pts xs ys) ≤ (xs.length - k.val) / 2 := by
  unfold keyshare_core.poly.berlekamp_welch at H
  dsimp only at H
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  rename_i hk0 hnk hyn
  obtain ⟨i1, hi1, H⟩ := bind_eq_ok H
  obtain ⟨e, he, H⟩ := bind_eq_ok H
  have hi1v : i1.val = xs.length - k.val := by
    have := ok_of_spec (UScalar.sub_spec (x := Slice.len xs) (y := k) (by scalar_tac)) hi1
    simpa using this.1
  have hev : e.val = (xs.length - k.val) / 2 := by
    obtain ⟨z, hz, hzv⟩ := UScalar.div_spec i1 (y := 2#usize) (by simp)
    rw [hz] at he; cases Result.ok_injective he; simpa [hi1v] using hzv
  -- Skip ahead over everything up to the final checks.
  repeat (obtain ⟨_, _, H⟩ := bind_eq_ok H)
  rename_i sol hsol
  obtain ⟨o, s1, s2⟩ := sol
  cases o with
  | none => exact absurd (Result.ok_injective H) (by simp)
  | some v =>
  try simp only at H
  repeat (obtain ⟨_, _, H⟩ := bind_eq_ok H)
  rename_i o1 ho1
  cases o1 with
  | none => exact absurd (Result.ok_injective H) (by simp)
  | some v1 =>
  obtain ⟨g, hg, H⟩ := bind_eq_ok H
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  rename_i hlen
  obtain ⟨i5, hi5, H⟩ := bind_eq_ok H
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  rename_i hdis
  have hgf : g = f := by simpa using Result.ok_injective H
  subst hgf
  have hyx : xs.length ≤ ys.length := by
    have : ys.val.length = xs.val.length := by simpa using hyn
    simp only [Slice.length]; omega
  have hi5v := ok_of_spec (disagreements_spec (alloc.vec.Vec.deref g) xs ys hyx) hi5
  rw [deref_val] at hi5v
  refine ⟨?_, ?_⟩
  · rw [gfList_length]; simp at hlen; scalar_tac
  · rw [← hi5v, ← hev]; scalar_tac

/-- **`poly::berlekamp_welch` returns the right polynomial.** Let the points
`xs` be distinct and `ys` the same length, and let `c` (at most `k`
coefficients) be the original polynomial, wrong at no more than (n - k) / 2 of
the values. If the extracted `berlekamp_welch` returns `some f`, then `f` is
`c`: they agree everywhere. -/
theorem berlekamp_welch_correct (xs ys : Slice U8) (k : Usize) (f : alloc.vec.Vec U8)
    (c : List GF8) (hnd : (gfList xs.val).Nodup) (hlen : ys.length = xs.length)
    (hk : k.val ≤ xs.length) (hc : c.length ≤ k.val)
    (herr : KeyshareV2.disagreements c (pts xs ys) ≤ (xs.length - k.val) / 2)
    (H : keyshare_core.poly.berlekamp_welch xs ys k = Result.ok (some f)) :
    ∀ z, horner (gfList f.val) z = horner c z := by
  obtain ⟨hf, hdf⟩ := bw_sound xs ys k f H
  have hpl : (pts xs ys).length = xs.length := by
    simp [pts, gfList_length, List.length_zip]; simp [Slice.length] at hlen; omega
  have hfst : (pts xs ys).map Prod.fst = gfList xs.val :=
    List.map_fst_zip (by simp [gfList_length]; simp [Slice.length] at hlen; omega)
  rw [← hpl] at hdf herr hk
  exact KeyshareV2.berlekamp_welch_output_correct (pts xs ys) c (gfList f.val) k.val
    (by rw [hfst]; exact hnd) hc hf hk herr hdf

end KeyshareCode
