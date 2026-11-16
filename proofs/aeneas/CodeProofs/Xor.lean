/-
  `xor::last_share` and `xor::combine` compute XOR sharing, as in V2.
-/
import CodeProofs.Shamir

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare KeyshareV2

namespace KeyshareCode

/-- `∑_{j ≤ r < n} Y[r·w + k]`: byte `k` of rows `j..n` added up. -/
def colSum (Y : List GF8) (w k j n : Nat) : GF8 :=
  if j < n then Y.getD (j * w + k) 0 + colSum Y w k (j + 1) n else 0
termination_by n - j

theorem colSum_step (Y : List GF8) (w k j n : Nat) (h : j < n) :
    colSum Y w k j n = Y.getD (j * w + k) 0 + colSum Y w k (j + 1) n := by
  rw [colSum, if_pos h]

theorem colSum_end (Y : List GF8) (w k j n : Nat) (h : ¬ j < n) : colSum Y w k j n = 0 := by
  rw [colSum, if_neg h]

theorem vec_set_getD (l : alloc.vec.Vec U8) (i : Usize) (v : U8) (k : Nat)
    (hi : i.val < l.val.length) :
    (l.set i v).val.getD k 0#u8 = if k = i.val then v else l.val.getD k 0#u8 := by
  split
  · subst_vars; simp [List.getD_eq_getElem?_getD, hi]
  · rename_i h; simp [List.getD_eq_getElem?_getD, List.getElem?_set, Ne.symm h]

/-! ### Adding one row into `out` -/

theorem combine_row_spec (Y : Slice U8) (w : Usize) (out : alloc.vec.Vec U8) (j i : Usize)
    (hrow : (j.val + 1) * w.val ≤ Y.length) (hlen : out.length = w.val) (hi : i.val ≤ w.val) :
    keyshare_core.xor.combine_loop1_loop0 Y w out j i ⦃ out' =>
      out'.length = w.val ∧ ∀ k < w.val, toGF (out'.val.getD k 0#u8) =
        if k < i.val then toGF (out.val.getD k 0#u8)
        else toGF (out.val.getD k 0#u8) + (gfList Y.val).getD (j.val * w.val + k) 0 ⦄ := by
  unfold keyshare_core.xor.combine_loop1_loop0
  have hymax : Y.length ≤ Usize.max := by simp [Slice.length]
  have hjw : j.val * w.val + w.val ≤ Y.length := by rw [Nat.add_mul, Nat.one_mul] at hrow; exact hrow
  if h : i < w then
    simp only [h, ite_true]
    have hiw : i.val < w.val := by scalar_tac
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    step as ⟨y, hy⟩
    step as ⟨old, back, hold, hback⟩
    step as ⟨r, hr⟩
    step as ⟨i6, hi6⟩
    subst hback
    have hol : out.val.length = w.val := by simpa using hlen
    step with combine_row_spec Y w (out.set i r) j i6 hrow (by simp [hlen]) (by omega)
      as ⟨out', ho1, ho2⟩
    refine ⟨ho1, fun k hk => ?_⟩
    rw [ho2 k hk, hi6, vec_set_getD _ _ _ _ (by omega)]
    have hr' : r = old ^^^ y := by scalar_tac
    by_cases hki : k < i.val
    · rw [if_pos (by omega), if_pos hki, if_neg (by omega)]
    · by_cases hk' : k = i.val
      · subst hk'
        rw [if_pos (by omega), if_neg hki, if_pos rfl, hr', toGF_xor, hold, hy,
          gfList_getD _ _ (by simp [Slice.length] at hjw ⊢; omega)]
        simp only [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega : i.val < out.val.length),
          Option.getD_some, hi2, hi1]
      · rw [if_neg (by omega), if_neg hki, if_neg hk']
  else
    simp only [h, ite_false, WP.spec_ok]
    refine ⟨hlen, fun k hk => ?_⟩
    rw [if_pos (by scalar_tac)]
termination_by w.val - i.val
decreasing_by all_goals scalar_tac

theorem combine_rows_spec (Y : Slice U8) (w : Usize) (out : alloc.vec.Vec U8) (count j : Usize)
    (hc : count.val * w.val ≤ Y.length) (hlen : out.length = w.val) (hj : j.val ≤ count.val) :
    keyshare_core.xor.combine_loop1 Y w out count j ⦃ out' =>
      out'.length = w.val ∧ ∀ k < w.val, toGF (out'.val.getD k 0#u8) =
        toGF (out.val.getD k 0#u8) + colSum (gfList Y.val) w.val k j.val count.val ⦄ := by
  unfold keyshare_core.xor.combine_loop1
  if h : j < count then
    simp only [h, ite_true]
    have hjc : j.val < count.val := by scalar_tac
    have hrow : (j.val + 1) * w.val ≤ Y.length :=
      Nat.le_trans (Nat.mul_le_mul_right _ (by omega)) hc
    step with combine_row_spec Y w out j 0#usize hrow hlen (by simp) as ⟨out1, h11, h12⟩
    step as ⟨j1, hj1⟩
    step with combine_rows_spec Y w out1 count j1 hc h11 (by omega) as ⟨out', h21, h22⟩
    refine ⟨h21, fun k hk => ?_⟩
    rw [h22 k hk, h12 k hk, if_neg (by simp), colSum_step _ _ _ _ _ hjc, hj1]
    grind
  else
    simp only [h, ite_false, WP.spec_ok]
    refine ⟨hlen, fun k hk => ?_⟩
    rw [colSum_end _ _ _ _ _ (by scalar_tac)]; ext1; simp
termination_by count.val - j.val
decreasing_by all_goals scalar_tac

/-! ### The same row loops in `last_share` -/

theorem last_row_spec (Y : Slice U8) (w : Usize) (out : alloc.vec.Vec U8) (j i : Usize)
    (hrow : (j.val + 1) * w.val ≤ Y.length) (hlen : out.length = w.val) (hi : i.val ≤ w.val) :
    keyshare_core.xor.last_share_loop1_loop0 Y w out j i ⦃ out' =>
      out'.length = w.val ∧ ∀ k < w.val, toGF (out'.val.getD k 0#u8) =
        if k < i.val then toGF (out.val.getD k 0#u8)
        else toGF (out.val.getD k 0#u8) + (gfList Y.val).getD (j.val * w.val + k) 0 ⦄ := by
  unfold keyshare_core.xor.last_share_loop1_loop0
  have hymax : Y.length ≤ Usize.max := by simp [Slice.length]
  have hjw : j.val * w.val + w.val ≤ Y.length := by rw [Nat.add_mul, Nat.one_mul] at hrow; exact hrow
  if h : i < w then
    simp only [h, ite_true]
    have hiw : i.val < w.val := by scalar_tac
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    step as ⟨y, hy⟩
    step as ⟨old, back, hold, hback⟩
    step as ⟨r, hr⟩
    step as ⟨i6, hi6⟩
    subst hback
    have hol : out.val.length = w.val := by simpa using hlen
    step with last_row_spec Y w (out.set i r) j i6 hrow (by simp [hlen]) (by omega)
      as ⟨out', ho1, ho2⟩
    refine ⟨ho1, fun k hk => ?_⟩
    rw [ho2 k hk, hi6, vec_set_getD _ _ _ _ (by omega)]
    have hr' : r = old ^^^ y := by scalar_tac
    by_cases hki : k < i.val
    · rw [if_pos (by omega), if_pos hki, if_neg (by omega)]
    · by_cases hk' : k = i.val
      · subst hk'
        rw [if_pos (by omega), if_neg hki, if_pos rfl, hr', toGF_xor, hold, hy,
          gfList_getD _ _ (by simp [Slice.length] at hjw ⊢; omega)]
        simp only [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega : i.val < out.val.length),
          Option.getD_some, hi2, hi1]
      · rw [if_neg (by omega), if_neg hki, if_neg hk']
  else
    simp only [h, ite_false, WP.spec_ok]
    refine ⟨hlen, fun k hk => ?_⟩
    rw [if_pos (by scalar_tac)]
termination_by w.val - i.val
decreasing_by all_goals scalar_tac

theorem last_rows_spec (Y : Slice U8) (w : Usize) (out : alloc.vec.Vec U8) (count j : Usize)
    (hc : count.val * w.val ≤ Y.length) (hlen : out.length = w.val) (hj : j.val ≤ count.val) :
    keyshare_core.xor.last_share_loop1 Y w out count j ⦃ out' =>
      out'.length = w.val ∧ ∀ k < w.val, toGF (out'.val.getD k 0#u8) =
        toGF (out.val.getD k 0#u8) + colSum (gfList Y.val) w.val k j.val count.val ⦄ := by
  unfold keyshare_core.xor.last_share_loop1
  if h : j < count then
    simp only [h, ite_true]
    have hjc : j.val < count.val := by scalar_tac
    have hrow : (j.val + 1) * w.val ≤ Y.length :=
      Nat.le_trans (Nat.mul_le_mul_right _ (by omega)) hc
    step with last_row_spec Y w out j 0#usize hrow hlen (by simp) as ⟨out1, h11, h12⟩
    step as ⟨j1, hj1⟩
    step with last_rows_spec Y w out1 count j1 hc h11 (by omega) as ⟨out', h21, h22⟩
    refine ⟨h21, fun k hk => ?_⟩
    rw [h22 k hk, h12 k hk, if_neg (by simp), colSum_step _ _ _ _ _ hjc, hj1]
    grind
  else
    simp only [h, ite_false, WP.spec_ok]
    refine ⟨hlen, fun k hk => ?_⟩
    rw [colSum_end _ _ _ _ _ (by scalar_tac)]; ext1; simp
termination_by count.val - j.val
decreasing_by all_goals scalar_tac

/-! ### Initialization loops -/

theorem combine_zeros_spec (w : Usize) (out : alloc.vec.Vec U8) (i : Usize)
    (hlen : out.length = i.val) (hi : i.val ≤ w.val) :
    keyshare_core.xor.combine_loop0 w out i ⦃ out' =>
      out'.length = w.val ∧ ∀ k < w.val, out'.val.getD k 0#u8 =
        if k < i.val then out.val.getD k 0#u8 else 0#u8 ⦄ := by
  unfold keyshare_core.xor.combine_loop0
  if h : i < w then
    simp only [h, ite_true]
    have hol : out.val.length = i.val := by simpa using hlen
    step as ⟨out1, hout1⟩
    step as ⟨i1, hi1⟩
    step with combine_zeros_spec w out1 i1 (by simp [hout1]; omega) (by scalar_tac) as ⟨o, h1, h2⟩
    refine ⟨h1, fun k hk => ?_⟩
    rw [h2 k hk, hout1, hi1]
    by_cases hki : k < i.val
    · rw [if_pos (by omega), if_pos hki]
      simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega : k < out.val.length)]
    · rw [if_neg hki]; split
      · have : k = i.val := by omega
        subst this
        simp [List.getD_eq_getElem?_getD, hol]
      · rfl
  else
    simp only [h, ite_false, WP.spec_ok]
    exact ⟨by scalar_tac, fun k hk => by rw [if_pos (by scalar_tac)]⟩
termination_by w.val - i.val
decreasing_by all_goals scalar_tac

theorem last_copy_spec (S : Slice U8) (w : Usize) (out : alloc.vec.Vec U8) (i : Usize)
    (hw : w.val ≤ S.length) (hlen : out.length = i.val) (hi : i.val ≤ w.val) :
    keyshare_core.xor.last_share_loop0 S w out i ⦃ out' =>
      out'.length = w.val ∧ ∀ k < w.val, out'.val.getD k 0#u8 =
        if k < i.val then out.val.getD k 0#u8 else S.val.getD k 0#u8 ⦄ := by
  unfold keyshare_core.xor.last_share_loop0
  if h : i < w then
    simp only [h, ite_true]
    have hol : out.val.length = i.val := by simpa using hlen
    have hiS : i.val < S.val.length := by simp [Slice.length] at hw; scalar_tac
    step as ⟨si, hsi⟩
    step as ⟨out1, hout1⟩
    step as ⟨i1, hi1⟩
    step with last_copy_spec S w out1 i1 hw (by simp [hout1]; omega) (by scalar_tac) as ⟨o, h1, h2⟩
    refine ⟨h1, fun k hk => ?_⟩
    rw [h2 k hk, hout1, hi1]
    by_cases hki : k < i.val
    · rw [if_pos (by omega), if_pos hki]
      simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega : k < out.val.length)]
    · rw [if_neg hki]; split
      · have : k = i.val := by omega
        subst this
        simp [List.getD_eq_getElem?_getD, hol, hsi, hiS]
      · rfl
  else
    simp only [h, ite_false, WP.spec_ok]
    exact ⟨by scalar_tac, fun k hk => by rw [if_pos (by scalar_tac)]⟩
termination_by w.val - i.val
decreasing_by all_goals scalar_tac

/-! ### The two functions -/

/-- **`xor::combine`** returns, for each byte `k < width`, the XOR (sum) of
byte `k` of every whole share in `shares`. -/
@[step]
theorem combine_spec (Y : Slice U8) (w : Usize) :
    keyshare_core.xor.combine Y w ⦃ out =>
      out.length = w.val ∧ ∀ k < w.val, toGF (out.val.getD k 0#u8) =
        colSum (gfList Y.val) w.val k 0 (Y.length / w.val) ⦄ := by
  unfold keyshare_core.xor.combine
  step with combine_zeros_spec w (alloc.vec.Vec.new U8) 0#usize (by simp) (by simp) as ⟨o, h1, h2⟩
  if hw : w = 0#usize then
    simp only [hw, ite_true, WP.spec_ok]
    have : w.val = 0 := by scalar_tac
    exact ⟨by simpa [hw] using h1, fun k hk => by scalar_tac⟩
  else
    simp only [hw, ite_false]
    have hw0 : 0 < w.val := by scalar_tac
    step as ⟨count, hcount⟩
    step with combine_rows_spec Y w o count 0#usize
      (by rw [hcount]; exact Nat.div_mul_le_self _ _) h1 (by simp) as ⟨out, g1, g2⟩
    refine ⟨g1, fun k hk => ?_⟩
    rw [g2 k hk, h2 k hk, if_neg (by simp), hcount]
    ext1; simp

/-- **`xor::last_share`** returns, for each byte `k`, `secret[k]` plus byte
`k` of every whole random share: the share that makes all of them add up to
the secret. -/
@[step]
theorem last_share_spec (S R : Slice U8) :
    keyshare_core.xor.last_share S R ⦃ out =>
      out.length = S.length ∧ ∀ k < S.length, toGF (out.val.getD k 0#u8) =
        (gfList S.val).getD k 0 + colSum (gfList R.val) S.length k 0 (R.length / S.length) ⦄ := by
  unfold keyshare_core.xor.last_share
  step with last_copy_spec S (Slice.len S) (alloc.vec.Vec.new U8) 0#usize (by simp) (by simp)
    (by simp) as ⟨o, h1, h2⟩
  have hcopy : ∀ k < S.length, toGF (o.val.getD k 0#u8) = (gfList S.val).getD k 0 := by
    intro k hk
    rw [h2 k (by simpa using hk), if_neg (by simp), gfList_getD _ _ (by simpa [Slice.length] using hk)]
    simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simpa [Slice.length] using hk)]
  if hw : Slice.len S = 0#usize then
    simp only [hw, ite_true, WP.spec_ok]
    have : S.length = 0 := by scalar_tac
    exact ⟨by simpa [this] using h1, fun k hk => by omega⟩
  else
    simp only [hw, ite_false]
    have hw0 : 0 < S.length := by scalar_tac
    step as ⟨count, hcount⟩
    step with last_rows_spec R (Slice.len S) o count 0#usize
      (by rw [hcount]; simpa using Nat.div_mul_le_self R.length S.length) h1 (by simp)
      as ⟨out, g1, g2⟩
    refine ⟨by simpa using g1, fun k hk => ?_⟩
    rw [g2 k (by simpa using hk), hcopy k hk, hcount]
    simp

theorem colSum_congr (Y Y' : List GF8) (w k j n : Nat)
    (h : ∀ r, j ≤ r → r < n → Y.getD (r * w + k) 0 = Y'.getD (r * w + k) 0) :
    colSum Y w k j n = colSum Y' w k j n := by
  induction h' : n - j generalizing j with
  | zero => rw [colSum_end _ _ _ _ _ (by omega), colSum_end _ _ _ _ _ (by omega)]
  | succ d ih =>
    rw [colSum_step Y w k j n (by omega), colSum_step Y' w k j n (by omega),
      h j (by omega) (by omega), ih (j + 1) (fun r h1 h2 => h r (by omega) h2) (by omega)]

theorem colSum_last (Y : List GF8) (w k n : Nat) :
    colSum Y w k 0 (n + 1) = colSum Y w k 0 n + Y.getD (n * w + k) 0 := by
  suffices ∀ j, j ≤ n → colSum Y w k j (n + 1) = colSum Y w k j n + Y.getD (n * w + k) 0 from
    this 0 (Nat.zero_le _)
  intro j hj
  induction h' : n - j generalizing j with
  | zero =>
    have : j = n := by omega
    subst this
    rw [colSum_step _ _ _ _ _ (by omega), colSum_end _ _ _ (j + 1) _ (by omega),
      colSum_end _ _ _ j j (by omega)]
    grind
  | succ d ih =>
    rw [colSum_step Y w k j (n + 1) (by omega), colSum_step Y w k j n (by omega),
      ih (j + 1) (by omega) (by omega)]
    grind

/-- **XOR round trip.** Suppose `shares` holds `count` random shares (the rows
of `R`) followed by the share `last_share S R` returned, all of width
`S.length > 0`. Then `combine` returns the secret `S`. -/
theorem xor_round_trip (S R Y : Slice U8) (last : alloc.vec.Vec U8) (count : Nat)
    (hw : 0 < S.length) (hR : R.length = count * S.length)
    (hY : Y.length = (count + 1) * S.length)
    (hrows : ∀ r < count, ∀ k < S.length,
      (gfList Y.val).getD (r * S.length + k) 0 = (gfList R.val).getD (r * S.length + k) 0)
    (hlast : ∀ k < S.length,
      toGF (last.val.getD k 0#u8) = (gfList Y.val).getD (count * S.length + k) 0)
    (hspec : ∀ k < S.length, toGF (last.val.getD k 0#u8) =
      (gfList S.val).getD k 0 + colSum (gfList R.val) S.length k 0 (R.length / S.length))
    (w : Usize) (hww : w.val = S.length) :
    keyshare_core.xor.combine Y w ⦃ out =>
      out.length = S.length ∧ ∀ k < S.length, toGF (out.val.getD k 0#u8) = (gfList S.val).getD k 0 ⦄ := by
  step with combine_spec Y w as ⟨out, h1, h2⟩
  refine ⟨by omega, fun k hk => ?_⟩
  have hcY : Y.length / w.val = count + 1 := by rw [hY, hww, Nat.mul_div_cancel _ hw]
  have hcR : R.length / S.length = count := by rw [hR, Nat.mul_div_cancel _ hw]
  rw [h2 k (by omega), hcY, hww, colSum_last, ← hlast k hk, hspec k hk, hcR,
    colSum_congr _ (gfList R.val) _ _ _ _ (fun r _ hr => hrows r hr k hk)]
  rw [show ∀ a b : GF8, b + (a + b) = a from fun a b => by
    ext1; simp only [GF8.add_val]
    rw [UInt8.xor_comm a.val, ← UInt8.xor_assoc, UInt8.xor_self, UInt8.zero_xor]]

end KeyshareCode
