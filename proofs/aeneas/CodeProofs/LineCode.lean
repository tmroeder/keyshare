/-
  The code within each printed line (`core/src/linecode.rs`): a Reed–Solomon
  code over GF(2^10) on the line's 19 information symbols, at the points
  0, 1, ..., 30. `spares` computes the 12 spare symbols as the values of the
  interpolating polynomial at 19..30, and whatever `rebuild` returns from the
  first n symbols (19 ≤ n ≤ 31) is the line's information, as long as at most
  (n - 19) / 2 of them are wrong.
-/
import CodeProofs.Poly10

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare KeyshareV2

namespace KeyshareCode

open P10 (gfList gfList_length deref_val bind_eq_ok ok_of_spec)

/-- The field element for the point `i` (the code uses `i as u16`). -/
def pt (i : Nat) : GF10 := ⟨(i % 1024).toUInt16, by
  rw [UInt16.lt_iff_toNat_lt]; simp; omega⟩

theorem pt_val (i : Nat) : (pt i).val.toNat = i % 1024 := by
  simp [pt]; omega

theorem pt_inj {i j : Nat} (hi : i < 1024) (hj : j < 1024) (h : pt i = pt j) : i = j := by
  have := congrArg (fun g : GF10 => g.val.toNat) h
  simp only [pt_val] at this; omega

theorem cast_pt (iu : Usize) (h : iu.val < 1024) : toGF10 (UScalar.cast .U16 iu) = pt iu.val := by
  have hv : (UScalar.cast .U16 iu).val = iu.val :=
    UScalar.cast_val_mod_pow_of_inBounds_eq _ _ (by simp; omega)
  ext1
  apply UInt16.toNat_inj.mp
  rw [pt_val, toGF10_val]
  have : (ofU16 (UScalar.cast .U16 iu)).toNat = iu.val := by
    rw [← hv]; rfl
  simp [this, Nat.and_two_pow_sub_one_eq_mod _ 10]

theorem nodup_pts (n : Nat) (hn : n ≤ 1024) : ((List.range n).map pt).Nodup := by
  unfold List.Nodup
  rw [List.pairwise_map]
  apply List.Pairwise.imp_of_mem _ (List.nodup_range)
  intro a b ha hb hab heq
  simp at ha hb
  exact hab (pt_inj (by omega) (by omega) heq)

/-! ### `points` -/

theorem lc_points_loop_spec (n : Usize) (xs : alloc.vec.Vec U16) (i : Usize) (hn : n.val ≤ 1024)
    (hi : i.val ≤ n.val) (hl : xs.val.length = i.val)
    (hv : ∀ j < i.val, toGF10 (xs.val.getD j 0#u16) = pt j) :
    keyshare_core.linecode.points_loop n xs i ⦃ r =>
      r.val.length = n.val ∧ ∀ j < n.val, toGF10 (r.val.getD j 0#u16) = pt j ⦄ := by
  unfold keyshare_core.linecode.points_loop
  if h : i < n then
    simp only [h, ite_true]
    have hin : i.val < n.val := by scalar_tac
    step as ⟨c, hc⟩
    have : xs.val.length < Usize.max := by scalar_tac
    step as ⟨xs1, hxs1⟩
    step as ⟨i1, hi1⟩
    step with lc_points_loop_spec n xs1 i1 hn (by omega) (by simp [hxs1, hl, hi1]) (by
      intro j hj
      rw [hxs1]
      by_cases hji : j < i.val
      · simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (show j < xs.val.length by omega)]
        have := hv j hji
        simpa [List.getD_eq_getElem?_getD] using this
      · have hj' : j = i.val := by omega
        subst hj'
        simp [List.getD_eq_getElem?_getD, List.getElem?_append_right (show xs.val.length ≤ i.val by omega), hl]
        rw [hc]; exact cast_pt i (by omega)) as ⟨r, hr1, hr2⟩
    exact ⟨hr1, hr2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = n.val := by scalar_tac
    exact ⟨by omega, fun j hj => hv j (by omega)⟩
termination_by n.val - i.val
decreasing_by all_goals scalar_tac

theorem gfList_eq_pts (l : List U16) (n : Nat) (hl : l.length = n)
    (hv : ∀ j < n, toGF10 (l.getD j 0#u16) = pt j) : gfList l = (List.range n).map pt := by
  apply List.ext_getElem
  · simp [gfList, hl]
  · intro j h1 h2
    have := hv j (by simp at h2; omega)
    simp [gfList] at h1 ⊢
    rw [← this]; simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h1]

@[step]
theorem lc_points_spec (n : Usize) (hn : n.val ≤ 1024) :
    keyshare_core.linecode.points n ⦃ r =>
      r.val.length = n.val ∧ gfList r.val = (List.range n.val).map pt ⦄ := by
  unfold keyshare_core.linecode.points
  step with lc_points_loop_spec n (alloc.vec.Vec.new U16) 0#usize hn (by simp) (by simp)
    (by intro j hj; simp at hj) as ⟨r, hl, hv⟩
  exact ⟨hl, gfList_eq_pts r.val n.val hl hv⟩

theorem INFO_val : keyshare_core.linecode.INFO.val = 19 := by
  simp [keyshare_core.linecode.INFO]

theorem SPARE_val : keyshare_core.linecode.SPARE.val = 12 := by
  simp [keyshare_core.linecode.SPARE]

/-! ### `spares` -/

theorem spares_loop_spec (info : Slice U16) (xs out : alloc.vec.Vec U16) (j : Usize)
    (hj : j.val ≤ 12) (hxs : xs.val.length = 19) (hout : out.val.length = j.val)
    (hv : ∀ t < j.val, toGF10 (out.val.getD t 0#u16) =
      P10.dotRange (gfList info.val) ((List.range 19).map
        (P10.basis (gfList xs.val) (pt (19 + t)) 19)) 0 (min info.length 19)) :
    keyshare_core.linecode.spares_loop info xs out j ⦃ r =>
      r.val.length = 12 ∧ ∀ t < 12, toGF10 (r.val.getD t 0#u16) =
        P10.dotRange (gfList info.val) ((List.range 19).map
          (P10.basis (gfList xs.val) (pt (19 + t)) 19)) 0 (min info.length 19) ⦄ := by
  unfold keyshare_core.linecode.spares_loop
  have hS := SPARE_val
  have hI := INFO_val
  if h : j < keyshare_core.linecode.SPARE then
    simp only [h, ite_true]
    have hj12 : j.val < 12 := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨x, hx⟩
    step with P10.interpolate_at_spec (alloc.vec.Vec.deref xs) info x as ⟨v, hvv⟩
    have : out.val.length < Usize.max := by scalar_tac
    step as ⟨out1, hout1⟩
    step as ⟨j1, hj1⟩
    step with spares_loop_spec info xs out1 j1 (by omega) hxs (by simp [hout1, hout, hj1]) (by
      intro t ht
      rw [hout1]
      by_cases htj : t < j.val
      · have := hv t htj
        simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (show t < out.val.length by omega)] at this ⊢
        exact this
      · have ht' : t = j.val := by omega
        subst ht'
        simp [List.getD_eq_getElem?_getD, List.getElem?_append_right (show out.val.length ≤ j.val by omega), hout]
        rw [hvv, hx, cast_pt i (by omega), hi, hI]
        simp [deref_val, hxs, Slice.length]) as ⟨r, hr1, hr2⟩
    exact ⟨hr1, hr2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = 12 := by scalar_tac
    exact ⟨by omega, fun t ht => hv t (by omega)⟩
termination_by 12 - j.val
decreasing_by all_goals scalar_tac

/-- **The spare symbols.** `spares` never fails and returns 12 symbols: for any
polynomial `c` (at most 19 coefficients) through the 19 information symbols
at the points 0..18, the spare symbols are its values at 19..30. -/
theorem linecode_spares_spec (info : Slice U16) (h : info.length = 19) :
    keyshare_core.linecode.spares info ⦃ r => r.val.length = 12 ∧
      ∀ c : List GF10, c.length ≤ 19 →
        (∀ i < 19, horner c (pt i) = toGF10 (info.val.getD i 0#u16)) →
        ∀ j < 12, toGF10 (r.val.getD j 0#u16) = horner c (pt (19 + j)) ⦄ := by
  unfold keyshare_core.linecode.spares
  have hI := INFO_val
  step with lc_points_spec keyshare_core.linecode.INFO (by omega) as ⟨xs, hxl, hxv⟩
  step with spares_loop_spec info xs (alloc.vec.Vec.new U16) 0#usize (by simp) (by omega)
    (by simp) (by intro t ht; simp at ht) as ⟨r, hrl, hrv⟩
  refine ⟨hrl, fun c hc hcv j hj => ?_⟩
  rw [hrv j hj]
  have hmin : min info.length 19 = 19 := by omega
  rw [hmin, hxv, hI]
  have := P10.lagrange_sum_correct ((List.range 19).map pt) (gfList info.val) c (pt (19 + j))
    (by simp [gfList_length]; simp [Slice.length] at h; omega) (nodup_pts 19 (by omega))
    (by simp; omega) (by
      intro k hk
      simp at hk
      have := hcv k hk
      have hkl : k < info.val.length := by simp [Slice.length] at h; omega
      simp [List.getD_eq_getElem?_getD, hk, gfList, List.getElem?_eq_getElem hkl] at this ⊢
      exact this)
  simpa using this

/-- Just the length, for the printed line. -/
theorem linecode_spares_len (info : Slice U16) (h : info.length = 19) :
    keyshare_core.linecode.spares info ⦃ r => r.val.length = 12 ⦄ := by
  step with linecode_spares_spec info h as ⟨r, hr, _⟩
  exact hr

/-! ### `rebuild` -/

/-- The received points of a line: `(i, syms[i])`. -/
def linePts (syms : List U16) : List (GF10 × GF10) :=
  ((List.range syms.length).map pt).zip (syms.map toGF10)

theorem rebuild_inner_spec (f info : alloc.vec.Vec U16) (x : Usize) (hx : x.val ≤ 19)
    (hl : info.val.length = x.val)
    (hv : ∀ i < x.val, toGF10 (info.val.getD i 0#u16) = horner (gfList f.val) (pt i)) :
    keyshare_core.linecode.rebuild_loop0_loop0 f info x ⦃ r =>
      r.val.length = 19 ∧ ∀ i < 19, toGF10 (r.val.getD i 0#u16) = horner (gfList f.val) (pt i) ⦄ := by
  unfold keyshare_core.linecode.rebuild_loop0_loop0
  have hI := INFO_val
  if h : x < keyshare_core.linecode.INFO then
    simp only [h, ite_true]
    have hx19 : x.val < 19 := by scalar_tac
    step as ⟨c, hc⟩
    step with P10.eval_spec (alloc.vec.Vec.deref f) c as ⟨v, hvv⟩
    have : info.val.length < Usize.max := by scalar_tac
    step as ⟨info1, hinfo1⟩
    step as ⟨x1, hx1⟩
    step with rebuild_inner_spec f info1 x1 (by omega) (by simp [hinfo1, hl, hx1]) (by
      intro t ht
      rw [hinfo1]
      by_cases htx : t < x.val
      · have := hv t htx
        simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (show t < info.val.length by omega)] at this ⊢
        exact this
      · have ht' : t = x.val := by omega
        subst ht'
        simp [List.getD_eq_getElem?_getD, List.getElem?_append_right (show info.val.length ≤ x.val by omega), hl]
        rw [hvv, hc, cast_pt x (by omega), deref_val]) as ⟨r, hr1, hr2⟩
    exact ⟨hr1, hr2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : x.val = 19 := by scalar_tac
    exact ⟨by omega, fun i hi => hv i (by omega)⟩
termination_by 19 - x.val
decreasing_by all_goals scalar_tac

theorem rebuild_loop0_ok (syms : Slice U16) (info : alloc.vec.Vec U16) :
    ∀ d (i : Usize), syms.length - i.val = d →
      keyshare_core.linecode.rebuild_loop0 syms i = ok (some info) →
      ∃ xs f, keyshare_core.linecode.points (Slice.len syms) = ok xs ∧
        keyshare_core.poly10.berlekamp_welch (alloc.vec.Vec.deref xs) syms
          keyshare_core.linecode.INFO = ok (some f) ∧
        keyshare_core.linecode.rebuild_loop0_loop0 f (alloc.vec.Vec.new U16) 0#usize = ok info := by
  intro d
  induction d with
  | zero =>
    intro i hd H
    unfold keyshare_core.linecode.rebuild_loop0 at H
    have hni : ¬ i < Slice.len syms := by simp [Slice.length] at hd; scalar_tac
    simp only [hni, ite_false] at H
    obtain ⟨xs, hxs, H⟩ := bind_eq_ok H
    obtain ⟨o, ho, H⟩ := bind_eq_ok H
    cases o with
    | none => exact absurd (Result.ok_injective H) (by simp)
    | some f =>
      obtain ⟨a, ha, H⟩ := bind_eq_ok H
      have : a = info := by simpa using Result.ok_injective H
      subst this
      exact ⟨xs, f, hxs, ho, ha⟩
  | succ d ih =>
    intro i hd H
    unfold keyshare_core.linecode.rebuild_loop0 at H
    have hi : i < Slice.len syms := by simp [Slice.length] at hd; scalar_tac
    simp only [hi, ite_true] at H
    obtain ⟨c, _, H⟩ := bind_eq_ok H
    split at H
    · exact absurd (Result.ok_injective H) (by simp)
    obtain ⟨i3, hi3, H⟩ := bind_eq_ok H
    have hi3v := ok_of_spec (UScalar.add_spec (x := i) (y := 1#usize) (by scalar_tac)) hi3
    exact ih i3 (by simp at hi3v; simp [Slice.length] at hd ⊢; omega) H

/-- **Typos are corrected.** If `rebuild` returns symbols from the first n
received symbols of a line (19 ≤ n ≤ 31), and some polynomial `c` (at most 19
coefficients) disagrees with at most (n - 19) / 2 of them, the result is the
19 values of `c` at the points 0..18: the line as printed. -/
theorem linecode_rebuild_correct (syms : Slice U16) (info : alloc.vec.Vec U16) (c : List GF10)
    (hn : 19 ≤ syms.length) (hn' : syms.length ≤ 31) (hc : c.length ≤ 19)
    (herr : KeyshareV2.disagreements c (linePts syms.val) ≤ (syms.length - 19) / 2)
    (H : keyshare_core.linecode.rebuild syms = ok (some info)) :
    info.val.length = 19 ∧ ∀ i < 19, toGF10 (info.val.getD i 0#u16) = horner c (pt i) := by
  have hI := INFO_val
  unfold keyshare_core.linecode.rebuild at H
  have h1 : ¬ Slice.len syms < keyshare_core.linecode.INFO := by scalar_tac
  simp only [h1, ite_false] at H
  obtain ⟨s, hs, H⟩ := bind_eq_ok H
  have hsv : s.val = 31 := by
    have := ok_of_spec (UScalar.add_spec (x := keyshare_core.linecode.INFO)
      (y := keyshare_core.linecode.SPARE) (by rw [hI, SPARE_val]; scalar_tac))
      (by rw [← hs]; unfold keyshare_core.linecode.SYMBOLS; rfl)
    have hS := SPARE_val
    first | omega | (obtain ⟨h, _⟩ := this; omega) | scalar_tac
  have h2 : ¬ Slice.len syms > s := by scalar_tac
  simp only [h2, ite_false] at H
  obtain ⟨xs, f, hxs, hbw, hloop⟩ := rebuild_loop0_ok syms info _ 0#usize rfl H
  obtain ⟨hxl, hxv⟩ := ok_of_spec (lc_points_spec (Slice.len syms) (by scalar_tac)) hxs
  have hdx : (alloc.vec.Vec.deref xs).val = xs.val := deref_val xs
  have hpts : P10.pts (alloc.vec.Vec.deref xs) syms = linePts syms.val := by
    simp only [P10.pts, linePts, hdx, hxv]; simp [gfList]
  have hfc := P10.berlekamp_welch_correct (alloc.vec.Vec.deref xs) syms keyshare_core.linecode.INFO
    f c (by rw [hdx, hxv]; exact nodup_pts _ (by scalar_tac))
    (by simp [Slice.length, hdx, hxl])
    (by rw [hI]; simp [Slice.length, hdx, hxl]; scalar_tac) (by rw [hI]; exact hc)
    (by rw [hpts, hI]; simp [Slice.length, hdx, hxl]; simpa [Slice.length] using herr) hbw
  obtain ⟨hl, hv⟩ := ok_of_spec (rebuild_inner_spec f (alloc.vec.Vec.new U16) 0#usize (by simp)
    (by simp) (by intro i hi; simp at hi)) hloop
  exact ⟨hl, fun i hi => by rw [hv i hi, hfc]⟩

end KeyshareCode
