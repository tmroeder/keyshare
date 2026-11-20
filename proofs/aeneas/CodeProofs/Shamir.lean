/-
  `shamir::share_at` and `shamir::recover` compute Shamir sharing and
  reconstruction, as in V1/V2.
-/
import CodeProofs.Bridge

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare KeyshareV2

namespace KeyshareCode

/-- The coefficients (above the constant term) of secret byte `i`. -/
def coeffRow (C : List GF8) (m i : Nat) : List GF8 := (C.drop (i * m)).take m

theorem coeffRow_length (C : List GF8) (m i : Nat) (h : (i + 1) * m ≤ C.length) :
    (coeffRow C m i).length = m := by
  simp [coeffRow, Nat.add_mul] at *; omega

theorem coeffRow_getElem (C : List GF8) (m i k : Nat) (hk : k < (coeffRow C m i).length) :
    (coeffRow C m i)[k] = C[i * m + k]'(by simp [coeffRow] at hk; omega) := by
  simp [coeffRow]

theorem share_inner_spec (coeffs : Slice U8) (m : Usize) (x : U8) (i : Usize) (acc : U8)
    (k : Usize) (hk : k.val ≤ m.val) (hc : (i.val + 1) * m.val ≤ coeffs.length) :
    keyshare_core.shamir.share_at_loop0_loop0 coeffs m x i acc k ⦃ v =>
      toGF v = horner ((coeffRow (gfList coeffs.val) m.val i.val).take k.val) (toGF x) +
        toGF x ^ k.val * toGF acc ⦄ := by
  unfold keyshare_core.shamir.share_at_loop0_loop0
  have hmax : coeffs.length ≤ Usize.max := by simp [Slice.length]
  if h : k > 0#usize then
    simp only [h, ite_true]
    have h0 : 0 < k.val := by scalar_tac
    have him : i.val * m.val + m.val ≤ Usize.max := by
      have := hc; rw [Nat.add_mul, Nat.one_mul] at this; omega
    step as ⟨k1, hk1⟩
    step as ⟨p, hp⟩
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨ci, hci⟩
    step as ⟨r, hr⟩
    step with share_inner_spec coeffs m x i r k1 (by omega) hc as ⟨v, hv⟩
    have hr' : r = p ^^^ ci := by scalar_tac
    have hrow : (coeffRow (gfList coeffs.val) m.val i.val).length = m.val :=
      coeffRow_length _ _ _ (by rw [gfList_length]; exact hc)
    have hkk : k.val = k1.val + 1 := by omega
    rw [hv, hkk, horner_take_succ _ _ _ (by omega), hr', toGF_xor, hp, hci,
      coeffRow_getElem _ _ _ _ (by omega), Semiring.pow_succ]
    simp only [gfList, List.getElem_map, hi3, hi2]
    grind
  else
    simp only [h, ite_false]
    have : k.val = 0 := by scalar_tac
    simp only [this, List.take_zero, horner, Semiring.pow_zero]; grind
termination_by k.val
decreasing_by all_goals scalar_tac

/-- The share value of secret byte `k` at `x`. -/
def shareSpec (S C : List GF8) (m k : Nat) (x : GF8) : GF8 :=
  shareAt (S.getD k 0) (coeffRow C m k) x

theorem share_outer_spec (secret coeffs : Slice U8) (m : Usize) (x : U8)
    (out : alloc.vec.Vec U8) (i : Usize) (hc : coeffs.length = secret.length * m.val)
    (hout : out.length = i.val) (hi : i.val ≤ secret.length) :
    keyshare_core.shamir.share_at_loop0 secret coeffs m x out i ⦃ out' =>
      out'.length = secret.length ∧ ∀ k < secret.length, toGF (out'.val.getD k 0#u8) =
        if k < i.val then toGF (out.val.getD k 0#u8)
        else shareSpec (gfList secret.val) (gfList coeffs.val) m.val k (toGF x) ⦄ := by
  unfold keyshare_core.shamir.share_at_loop0
  have hsmax : secret.length ≤ Usize.max := by simp [Slice.length]
  if h : i < Slice.len secret then
    simp only [h, ite_true]
    have hil : i.val < secret.length := by scalar_tac
    have hcm : (i.val + 1) * m.val ≤ coeffs.length := by
      rw [hc]; exact Nat.mul_le_mul_right _ (by omega)
    step with share_inner_spec coeffs m x i 0#u8 m (Nat.le_refl _) hcm as ⟨acc, hacc⟩
    step as ⟨p, hp⟩
    step as ⟨si, hsi⟩
    step as ⟨r, hr⟩
    step as ⟨out1, hout1⟩
    step as ⟨i5, hi5⟩
    step with share_outer_spec secret coeffs m x out1 i5 hc
      (by simp [hout1]; scalar_tac) (by omega) as ⟨out', ho1, ho2⟩
    refine ⟨ho1, fun k hk => ?_⟩
    rw [ho2 k hk, hi5]
    have hrow : (coeffRow (gfList coeffs.val) m.val i.val).length = m.val :=
      coeffRow_length _ _ _ (by rw [gfList_length]; exact hcm)
    have hol : out.val.length = i.val := by simpa using hout
    by_cases hki : k < i.val
    · rw [if_pos (by omega), if_pos hki, hout1]
      simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega : k < out.val.length)]
    · by_cases hk' : k = i.val
      · subst hk'
        rw [if_pos (by omega), if_neg hki, hout1]
        simp only [List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega : out.val.length ≤ i.val),
          hol, Nat.sub_self, List.getElem?_cons_zero, Option.getD_some]
        have hr' : r = p ^^^ si := by scalar_tac
        rw [hr', toGF_xor, hp, hacc, hsi, List.take_of_length_le (Nat.le_of_eq hrow), shareSpec, shareAt,
          gfList_getD _ _ (by simpa [Slice.length] using hil), toGF_zero]
        ext1; simp [mulSpec_zero, mulSpec_comm, UInt8.xor_comm]
        rw [mulSpec_comm 0, mulSpec_zero, UInt8.zero_xor]
      · rw [if_neg (by omega), if_neg hki]
  else
    simp only [h, ite_false]
    have hie : i.val = secret.length := by scalar_tac
    simp only [WP.spec_ok]
    refine ⟨by omega, fun k hk => ?_⟩
    rw [if_pos (by omega)]
termination_by secret.length - i.val
decreasing_by all_goals scalar_tac

/-- **`shamir::share_at`** returns, for each secret byte `k`, Shamir's share
`s_k + c_{k,1} x + ... + c_{k,m} x^m` at `x` (V1's `shareAt`), where the
coefficients of byte `k` are `coeffs[k·m .. (k+1)·m]`. -/
@[step]
theorem share_at_spec (secret coeffs : Slice U8) (m : Usize) (x : U8)
    (hc : coeffs.length = secret.length * m.val) :
    keyshare_core.shamir.share_at secret coeffs m x ⦃ out =>
      out.length = secret.length ∧ ∀ k < secret.length, toGF (out.val.getD k 0#u8) =
        shareAt ((gfList secret.val).getD k 0) (coeffRow (gfList coeffs.val) m.val k) (toGF x) ⦄ := by
  unfold keyshare_core.shamir.share_at
  step with share_outer_spec secret coeffs m x (alloc.vec.Vec.new U8) 0#usize hc (by simp)
    (by simp) as ⟨out, h1, h2⟩
  exact ⟨h1, fun k hk => by rw [h2 k hk, if_neg (by simp)]; rfl⟩

/-! ### `shamir::recover` -/

/-- Column `i` of the shares, from share `j` on: byte `i` of each share's data. -/
def column (Y : List GF8) (width i j n : Nat) : List GF8 :=
  (List.range' j (n - j)).map (fun j' => Y.getD (j' * width + i) 0)

theorem gather_spec (xs ys : Slice U8) (width i : Usize) (col : alloc.vec.Vec U8) (j : Usize)
    (hw : i.val < width.val) (hy : xs.length * width.val ≤ ys.length)
    (hcol : col.length + (xs.length - j.val) ≤ Usize.max) (hj : j.val ≤ xs.length) :
    keyshare_core.shamir.recover_at_loop0_loop0 xs ys width i col j ⦃ col' =>
      gfList col'.val = gfList col.val ++ column (gfList ys.val) width.val i.val j.val xs.length ⦄ := by
  unfold keyshare_core.shamir.recover_at_loop0_loop0
  have hymax : ys.length ≤ Usize.max := by simp [Slice.length]
  if h : j < Slice.len xs then
    simp only [h, ite_true]
    have hjl : j.val < xs.length := by scalar_tac
    have hjw : j.val * width.val + i.val < ys.length := by
      have : (j.val + 1) * width.val ≤ xs.length * width.val := Nat.mul_le_mul_right _ (by omega)
      rw [Nat.add_mul, Nat.one_mul] at this; omega
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨y, hy'⟩
    step as ⟨col1, hcol1⟩
    step as ⟨j1, hj1⟩
    have hc1 : col1.length = col.length + 1 := by simp [hcol1]
    step with gather_spec xs ys width i col1 j1 hw hy (by rw [hc1]; omega) (by omega)
      as ⟨col', hc'⟩
    rw [hc', hcol1, hj1]
    simp only [column, gfList, List.map_append, List.map_cons, List.map_nil, List.append_assoc,
      List.cons_append, List.nil_append]
    congr 1
    have hhead : toGF y = (gfList ys.val).getD (j.val * width.val + i.val) 0 := by
      rw [gfList_getD _ _ (by simpa [Slice.length] using hjw), hy']
      simp only [hi3, hi2]
    rw [show xs.length - j.val = (xs.length - (j.val + 1)) + 1 by omega, List.range'_succ,
      List.map_cons, ← gfList, hhead]
  else
    simp only [h, ite_false]
    have : xs.length - j.val = 0 := by scalar_tac
    simp [column, this]
termination_by xs.length - j.val
decreasing_by all_goals scalar_tac

theorem wipe_spec (col : alloc.vec.Vec U8) (j : Usize) :
    keyshare_core.shamir.recover_at_loop0_loop1 col j ⦃ _ => True ⦄ := by
  unfold keyshare_core.shamir.recover_at_loop0_loop1
  if h : j < alloc.vec.Vec.len col then
    simp only [h, ite_true]
    step as ⟨old, back, hold, hback⟩
    step as ⟨j1, hj1⟩
    step with wipe_spec (back 0#u8) j1
  else
    simp [h]
termination_by col.length - j.val
decreasing_by
  all_goals (subst_vars; simp at *; scalar_tac)

theorem column_length (Y : List GF8) (width i j n : Nat) :
    (column Y width i j n).length = n - j := by simp [column]

theorem column_getD (Y : List GF8) (width i n j : Nat) (hj : j < n) :
    (column Y width i 0 n).getD j 0 = Y.getD (j * width + i) 0 := by
  simp [column, List.getD_eq_getElem?_getD, hj]

theorem deref_val (l : alloc.vec.Vec U8) : (alloc.vec.Vec.deref l).val = l.val := by
  simp [alloc.vec.Vec.deref]

theorem recover_outer_spec (xs ys : Slice U8) (width : Usize) (l out : alloc.vec.Vec U8)
    (i : Usize) (hy : xs.length * width.val ≤ ys.length) (hout : out.length = i.val)
    (hi : i.val ≤ width.val) :
    keyshare_core.shamir.recover_at_loop0 xs ys width l out i ⦃ out' =>
      out'.length = width.val ∧ ∀ k < width.val, toGF (out'.val.getD k 0#u8) =
        if k < i.val then toGF (out.val.getD k 0#u8)
        else dotRange (column (gfList ys.val) width.val k 0 xs.length) (gfList l.val) 0
          (min xs.length l.length) ⦄ := by
  unfold keyshare_core.shamir.recover_at_loop0
  have hxmax : xs.length ≤ Usize.max := by simp [Slice.length]
  if h : i < width then
    simp only [h, ite_true]
    have hiw : i.val < width.val := by scalar_tac
    step with gather_spec xs ys width i (alloc.vec.Vec.new U8) 0#usize hiw hy (by simp; try omega)
      (by simp) as ⟨col, hcol⟩
    have hcolv : gfList col.val = column (gfList ys.val) width.val i.val 0 xs.length := by
      simpa [gfList] using hcol
    have hcl : col.length = xs.length := by
      have := congrArg List.length hcolv
      rw [gfList_length, column_length] at this; simpa using this
    step as ⟨d, hd⟩
    step as ⟨out1, hout1⟩
    step with wipe_spec col 0#usize
    step as ⟨i2, hi2⟩
    have hol0 : out.val.length = i.val := by simpa using hout
    step with recover_outer_spec xs ys width l out1 i2 hy (by simp [hout1]; omega) (by omega)
      as ⟨out', ho1, ho2⟩
    refine ⟨ho1, fun k hk => ?_⟩
    rw [ho2 k hk, hi2]
    have hol : out.val.length = i.val := by simpa using hout
    by_cases hki : k < i.val
    · rw [if_pos (by omega), if_pos hki, hout1]
      simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega : k < out.val.length)]
    · by_cases hk' : k = i.val
      · subst hk'
        rw [if_pos (by omega), if_neg hki, hout1]
        simp only [List.getD_eq_getElem?_getD,
          List.getElem?_append_right (by omega : out.val.length ≤ i.val), hol, Nat.sub_self,
          List.getElem?_cons_zero, Option.getD_some]
        rw [hd, deref_val, deref_val, hcolv]
        simp only [Slice.length, deref_val]
        rw [show col.val.length = xs.length by simpa using hcl]
      · rw [if_neg (by omega), if_neg hki]
  else
    simp only [h, ite_false]
    simp only [WP.spec_ok]
    refine ⟨by scalar_tac, fun k hk => ?_⟩
    rw [if_pos (by scalar_tac)]
termination_by width.val - i.val
decreasing_by all_goals scalar_tac

/-- **`shamir::recover_at` is correct.** Let the points `xs` be distinct, and
for each byte position `k < width` let column `k` of the shares (byte `k` of
share `j` is `ys[j·width + k]`) hold the values at the points of a polynomial
`f k` with at most `xs.length` coefficients. Then the extracted `recover_at`
never fails and its byte `k` is `f k` at `x`. -/
theorem recover_at_correct (xs ys : Slice U8) (width : Usize) (x : U8) (f : Nat → List GF8)
    (hy : xs.length * width.val ≤ ys.length) (hnd : (gfList xs.val).Nodup)
    (hf : ∀ k < width.val, (f k).length ≤ xs.length)
    (hpts : ∀ k < width.val, ∀ j < xs.length,
      horner (f k) ((gfList xs.val).getD j 0) = (gfList ys.val).getD (j * width.val + k) 0) :
    keyshare_core.shamir.recover_at xs ys width x ⦃ out =>
      out.length = width.val ∧ ∀ k < width.val, toGF (out.val.getD k 0#u8) = horner (f k) (toGF x) ⦄ := by
  unfold keyshare_core.shamir.recover_at
  step with lagrange_at_spec xs x as ⟨l, hl1, hl2⟩
  step with recover_outer_spec xs ys width l (alloc.vec.Vec.new U8) 0#usize hy (by simp) (by simp)
    as ⟨out, ho1, ho2⟩
  refine ⟨ho1, fun k hk => ?_⟩
  rw [ho2 k hk, if_neg (by simp)]
  have hll : l.length = xs.length := hl1
  have hX : (gfList xs.val).length = xs.length := gfList_length _
  rw [hll, Nat.min_self]
  rw [dotRange_congr _ _ ((List.range xs.length).map (basis (gfList xs.val) (toGF x) xs.length))]
  · rw [← hX]
    apply lagrange_sum_correct _ _ (f k) _
    · rw [column_length]; omega
    · exact hnd
    · have := hf k hk; omega
    · intro j hj; rw [column_getD _ _ _ _ _ (by omega)]; rw [hX] at hj; exact hpts k hk j hj
  · intro j _ hj
    have hjl : j < l.val.length := by simpa using (show j < l.length by omega)
    have := hl2 j hj
    simp only [gfList, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hj,
      Option.map_some, Option.getD_some] at this ⊢
    simp [hjl] at this ⊢
    exact this

/-- **`shamir::recover` is correct**: `recover_at` at 0, the secret byte. -/
theorem recover_correct (xs ys : Slice U8) (width : Usize) (f : Nat → List GF8)
    (hy : xs.length * width.val ≤ ys.length) (hnd : (gfList xs.val).Nodup)
    (hf : ∀ k < width.val, (f k).length ≤ xs.length)
    (hpts : ∀ k < width.val, ∀ j < xs.length,
      horner (f k) ((gfList xs.val).getD j 0) = (gfList ys.val).getD (j * width.val + k) 0) :
    keyshare_core.shamir.recover xs ys width ⦃ out =>
      out.length = width.val ∧ ∀ k < width.val, toGF (out.val.getD k 0#u8) = horner (f k) 0 ⦄ := by
  unfold keyshare_core.shamir.recover
  step with recover_at_correct xs ys width 0#u8 f hy hnd hf hpts as ⟨out, h1, h2⟩
  exact ⟨h1, fun k hk => by rw [h2 k hk, toGF_zero]⟩

/-- **Shamir round trip at the level of the code.** If the share data `ys`
holds, for each share `j` and byte `k`, the Shamir share
`shareAt S[k] (coefficient row k) xs[j]` (what `share_at` returns, by
`share_at_spec`) with `m` coefficients per byte and `m + 1 ≤ xs.length`
distinct points, then the extracted `recover` returns the secret `S`. -/
theorem recover_shares (xs ys : Slice U8) (width : Usize) (S C : List GF8) (m : Nat)
    (hy : xs.length * width.val ≤ ys.length) (hnd : (gfList xs.val).Nodup)
    (hm : m + 1 ≤ xs.length) (hC : width.val * m ≤ C.length)
    (hshares : ∀ k < width.val, ∀ j < xs.length,
      (gfList ys.val).getD (j * width.val + k) 0 =
        shareAt (S.getD k 0) (coeffRow C m k) ((gfList xs.val).getD j 0)) :
    keyshare_core.shamir.recover xs ys width ⦃ out =>
      out.length = width.val ∧ ∀ k < width.val, toGF (out.val.getD k 0#u8) = S.getD k 0 ⦄ := by
  step with recover_correct xs ys width (fun k => S.getD k 0 :: coeffRow C m k) hy hnd
    (fun k hk => by
      have := coeffRow_length C m k (by
        have : (k + 1) * m ≤ width.val * m := Nat.mul_le_mul_right _ (by omega)
        omega)
      simp only [List.length_cons, this]; omega)
    (fun k hk j hj => by rw [hshares k hk j hj]; rfl) as ⟨out, h1, h2⟩
  refine ⟨h1, fun k hk => ?_⟩
  rw [h2 k hk]; simp [horner]; grind

end KeyshareCode
