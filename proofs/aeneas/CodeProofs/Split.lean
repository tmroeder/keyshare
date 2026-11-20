/-
  `sharing::split_shamir` and `sharing::split_xor`: the share layout and the
  share data, in terms of `share_at` and `last_share`.
-/
import CodeProofs.Security

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### Helpers -/

theorem wipe_loop_spec (v : Slice U8) (i : Usize) :
    keyshare_core.sharing.wipe_loop v i ⦃ _ => True ⦄ := by
  unfold keyshare_core.sharing.wipe_loop
  if h : i < Slice.len v then
    simp only [h, ite_true]
    step as ⟨v1, hv1⟩
    step as ⟨i1, hi1⟩
    step with wipe_loop_spec v1 i1
  else
    simp [h]
termination_by v.length - i.val
decreasing_by all_goals (subst_vars; simp_all; scalar_tac)

@[step]
theorem sharing_wipe_spec (v : Slice U8) : keyshare_core.sharing.wipe v ⦃ _ => True ⦄ := by
  unfold keyshare_core.sharing.wipe
  step with wipe_loop_spec v 0#usize

theorem copy0_spec (p : Slice U8) (out : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ p.val.length) (hb : out.val.length + (p.val.length - i.val) ≤ Usize.max) :
    keyshare_core.sharing.with_header_loop0 p out i ⦃ r => r.val = out.val ++ p.val.drop i.val ⦄ := by
  unfold keyshare_core.sharing.with_header_loop0
  if h : i < Slice.len p then
    simp only [h, ite_true]
    have hil : i.val < p.length := by scalar_tac
    step as ⟨a, ha⟩
    step as ⟨out1, hout1⟩
    step as ⟨i1, hi1⟩
    step with copy0_spec p out1 i1 (by simp [Slice.length] at hil; omega)
      (by simp only [hout1, List.length_append, List.length_singleton]; simp [Slice.length] at hil; omega) as ⟨r, hr⟩
    rw [hr, hout1, hi1, ha]
    simp only [List.append_assoc, List.cons_append, List.nil_append]
    congr 1
    conv_rhs => rw [List.drop_eq_getElem_cons (by simpa [Slice.length] using hil)]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : p.val.length ≤ i.val := by scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by p.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

theorem copy1_spec (p : Slice U8) (out : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ p.val.length) (hb : out.val.length + (p.val.length - i.val) ≤ Usize.max) :
    keyshare_core.sharing.with_header_loop1 p out i ⦃ r => r.val = out.val ++ p.val.drop i.val ⦄ := by
  unfold keyshare_core.sharing.with_header_loop1
  if h : i < Slice.len p then
    simp only [h, ite_true]
    have hil : i.val < p.length := by scalar_tac
    step as ⟨a, ha⟩
    step as ⟨out1, hout1⟩
    step as ⟨i1, hi1⟩
    step with copy1_spec p out1 i1 (by simp [Slice.length] at hil; omega)
      (by simp only [hout1, List.length_append, List.length_singleton]; simp [Slice.length] at hil; omega) as ⟨r, hr⟩
    rw [hr, hout1, hi1, ha]
    simp only [List.append_assoc, List.cons_append, List.nil_append]
    congr 1
    conv_rhs => rw [List.drop_eq_getElem_cons (by simpa [Slice.length] using hil)]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : p.val.length ≤ i.val := by scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by p.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

@[step]
theorem with_header_spec (p d : Slice U8) (hb : p.length + d.length ≤ Usize.max) :
    keyshare_core.sharing.with_header p d ⦃ r => r.val = p.val ++ d.val ⦄ := by
  unfold keyshare_core.sharing.with_header
  step with copy0_spec p (alloc.vec.Vec.new U8) 0#usize (by simp) (by simp [Slice.length] at hb ⊢) as ⟨o, ho⟩
  step with copy1_spec d o 0#usize (by simp) (by simp [ho, Slice.length] at hb ⊢; omega)
    as ⟨r, hr⟩
  rw [hr, ho]; simp

/-- A vector of byte vectors as a list of byte lists. -/
def vals (v : alloc.vec.Vec (alloc.vec.Vec U8)) : List (List U8) := v.val.map (·.val)

/-! ### `split_shamir` -/

/-- Share `q` of a Shamir split: the header `[1, q + 1]`, then the output of
the extracted `share_at` at the point `q + 1`. -/
def ShamirShareOk (secret coeffs : Slice U8) (m : Usize) (q : Nat) (s : List U8) : Prop :=
  ∃ x : U8, x.val = q + 1 ∧ s = [1#u8, x] ++ outVal (keyshare_core.shamir.share_at secret coeffs m x)

theorem split_shamir_loop_spec (secret coeffs : Slice U8) (n m : Usize)
    (shares : alloc.vec.Vec (alloc.vec.Vec U8)) (j : Usize)
    (hn : n.val ≤ 255) (hj : j.val ≤ n.val) (hlen : shares.val.length = j.val)
    (hc : coeffs.length = secret.length * m.val) (hsec : secret.length + 2 ≤ Usize.max)
    (hsh : ∀ q < j.val, ShamirShareOk secret coeffs m q ((vals shares).getD q [])) :
    keyshare_core.sharing.split_shamir_loop secret coeffs n m shares j ⦃ r =>
      r.val.length = n.val ∧ ∀ q < n.val, ShamirShareOk secret coeffs m q ((vals r).getD q []) ⦄ := by
  unfold keyshare_core.sharing.split_shamir_loop
  if h : j < n then
    simp only [h, ite_true]
    have hjn : j.val < n.val := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨x, hx⟩
    obtain ⟨data, hdata, hd1, _⟩ := spec_ok (share_at_spec secret coeffs m x hc)
    rw [hdata]; try simp only [bind_tc_ok]
    have hxv : x.val = j.val + 1 := by
      rw [hx, UScalar.cast_val_mod_pow_of_inBounds_eq _ _ (by scalar_tac)]; omega
    step as ⟨hs, hhs⟩
    have hhsv : hs.val = [1#u8, x] := by
      rw [hhs, Array.val_to_slice, Array.make_val]; simp [keyshare_core.sharing.THRESHOLD]
    have hdl : (alloc.vec.Vec.deref data).val.length = secret.val.length := by
      rw [deref_val]; simpa [Slice.length] using hd1
    step with with_header_spec hs (alloc.vec.Vec.deref data) (by
      have h2 : hs.val.length = 2 := by rw [hhsv]; rfl
      simp only [Slice.length] at hsec ⊢; omega) as ⟨v, hv⟩
    step as ⟨shares1, hsh1⟩
    simp only [lift, alloc.vec.Vec.deref_mut]
    step with sharing_wipe_spec
    step with split_shamir_loop_spec secret coeffs n m shares1 i hn (by omega)
      (by simp [hsh1, hlen, hi]) hc hsec (by
        intro q hq
        have hv1 : vals shares1 = vals shares ++ [v.val] := by simp [vals, hsh1]
        have hvl : (vals shares).length = j.val := by simp [vals, hlen]
        rw [hv1]
        by_cases hqj : q < j.val
        · rw [List.getD_append _ _ _ _ (by omega)]; exact hsh q hqj
        · have : q = j.val := by omega
          subst this
          rw [List.getD_append_right _ _ _ _ (by omega), hvl, Nat.sub_self]
          refine ⟨x, hxv, ?_⟩
          simp only [List.getD_cons_zero, hv, hhsv, deref_val, hdata, outVal_ok]) as ⟨r, hr1, hr2⟩
    exact ⟨hr1, hr2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = n.val := by scalar_tac
    exact ⟨by omega, fun q hq => hsh q (by omega)⟩
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

theorem shamir_random_len_spec (w t : Usize) (ht : 1 ≤ t.val) (h : w.val * (t.val - 1) ≤ Usize.max) :
    keyshare_core.sharing.shamir_random_len w t ⦃ r => r.val = w.val * (t.val - 1) ⦄ := by
  unfold keyshare_core.sharing.shamir_random_len
  step as ⟨i, hi⟩
  step as ⟨r, hr⟩
  rw [hr, hi]

/-- **`split_shamir`.** With `1 ≤ t ≤ n ≤ 255` and `secret.length · (t - 1)`
coefficient bytes, the extracted `split_shamir` returns `n` shares, share `q`
being `[1, q + 1]` followed by `share_at` at `q + 1`. Otherwise it returns an
error. It never panics. -/
theorem split_shamir_spec (secret coeffs : Slice U8) (t n : Usize)
    (hsec : secret.length + 2 ≤ Usize.max) (hover : secret.length * (t.val - 1) ≤ Usize.max) :
    keyshare_core.sharing.split_shamir secret coeffs t n ⦃ r =>
      match r with
      | .Ok shares => 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
          coeffs.length = secret.length * (t.val - 1) ∧ shares.val.length = n.val ∧
          ∃ m : Usize, m.val = t.val - 1 ∧
            ∀ q < n.val, ShamirShareOk secret coeffs m q ((vals shares).getD q [])
      | .Err _ => ¬ (1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
          coeffs.length = secret.length * (t.val - 1)) ⦄ := by
  unfold keyshare_core.sharing.split_shamir
  if h0 : t = 0#usize then
    simp only [h0, ite_true, WP.spec_ok]; simp
  else
    simp only [h0, ite_false]
    have ht : 1 ≤ t.val := by scalar_tac
    if h1 : n > keyshare_core.sharing.MAX_SHARES then
      simp only [h1, ite_true, WP.spec_ok]
      have : 255 < n.val := by simp [keyshare_core.sharing.MAX_SHARES] at h1; scalar_tac
      omega
    else
      simp only [h1, ite_false]
      have hn : n.val ≤ 255 := by simp [keyshare_core.sharing.MAX_SHARES] at h1; scalar_tac
      if h2 : t > n then
        simp only [h2, ite_true, WP.spec_ok]
        have : n.val < t.val := by scalar_tac
        omega
      else
        simp only [h2, ite_false]
        have htn : t.val ≤ n.val := by scalar_tac
        step as ⟨m, hm⟩
        step with shamir_random_len_spec (Slice.len secret) t ht (by simpa using hover) as ⟨len, hlen⟩
        if h3 : Slice.len coeffs != len then
          simp only [h3, ite_true, WP.spec_ok]
          intro ⟨_, _, _, hc⟩
          simp only [bne_iff_ne, ne_eq] at h3
          apply h3; scalar_tac
        else
          simp only [h3, Bool.false_eq_true, ite_false]
          have hc : coeffs.length = secret.length * m.val := by
            simp only [bne_iff_ne, ne_eq, Decidable.not_not] at h3
            have := congrArg UScalar.val h3; simp at this hlen; simp only [Slice.length]; rw [this, hlen, hm]
          step with split_shamir_loop_spec secret coeffs n m (alloc.vec.Vec.new _) 0#usize hn
            (by simp) (by simp) hc hsec (by simp) as ⟨r, hr1, hr2⟩
          exact ⟨ht, htn, hn, by rw [hc, hm], hr1, m, hm, hr2⟩

/-! ### `split_xor` -/

/-- Random row `q` of the flat random bytes: bytes `q·L .. q·L + L`. -/
def row (r : List U8) (L q : Nat) : List U8 := (List.range L).map (fun b => r.getD (q * L + b) 0#u8)

theorem xor_row_loop_spec (randoms : Slice U8) (width j : Usize) (s : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ width.val) (hr : (j.val + 1) * width.val ≤ randoms.length)
    (hs : s.val.length + (width.val - i.val) ≤ Usize.max) :
    keyshare_core.sharing.split_xor_loop0_loop0 randoms width j s i ⦃ s' =>
      s'.val = s.val ++ ((List.range' i.val (width.val - i.val)).map
        (fun b => randoms.val.getD (j.val * width.val + b) 0#u8)) ⦄ := by
  unfold keyshare_core.sharing.split_xor_loop0_loop0
  have hrmax : randoms.length ≤ Usize.max := by simp [Slice.length]
  if h : i < width then
    simp only [h, ite_true]
    have hiw : i.val < width.val := by scalar_tac
    have hidx : j.val * width.val + i.val < randoms.length := by
      rw [Nat.add_mul, Nat.one_mul] at hr; omega
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    step as ⟨a, ha⟩
    step as ⟨s1, hs1⟩
    step as ⟨i4, hi4⟩
    step with xor_row_loop_spec randoms width j s1 i4 (by omega) hr
      (by simp only [hs1, List.length_append, List.length_singleton]; omega) as ⟨s', hs'⟩
    rw [hs', hs1, hi4]
    rw [show width.val - i.val = (width.val - (i.val + 1)) + 1 by omega, List.range'_succ]
    simp only [List.map_cons, List.append_assoc, List.cons_append, List.nil_append]
    congr 2
    have hidx' : j.val * width.val + i.val < randoms.val.length := by simpa [Slice.length] using hidx
    have hi2' : i2.val = j.val * width.val + i.val := by omega
    rw [ha, List.getD_eq_getElem?_getD]
    simp [hi2', List.getElem?_eq_getElem hidx']
  else
    simp only [h, ite_false, WP.spec_ok]
    have : width.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by width.val - i.val
decreasing_by all_goals scalar_tac

theorem xor_rows_spec (randoms : Slice U8) (n width : Usize)
    (shares : alloc.vec.Vec (alloc.vec.Vec U8)) (j : Usize)
    (hj : j.val + 1 ≤ n.val) (hlen : shares.val.length = j.val)
    (hr : (n.val - 1) * width.val ≤ randoms.length) (hw : width.val + 1 ≤ Usize.max)
    (hsh : ∀ q < j.val, (vals shares).getD q [] = 0#u8 :: row randoms.val width.val q) :
    keyshare_core.sharing.split_xor_loop0 randoms n width shares j ⦃ r =>
      r.val.length = n.val - 1 ∧
        ∀ q < n.val - 1, (vals r).getD q [] = 0#u8 :: row randoms.val width.val q ⦄ := by
  unfold keyshare_core.sharing.split_xor_loop0
  step as ⟨i, hi⟩
  if h : i < n then
    simp only [h, ite_true]
    have hjn : j.val + 1 < n.val := by scalar_tac
    step as ⟨s, hs⟩
    have hsv : s.val = [0#u8] := by
      rw [hs]; simp [keyshare_core.sharing.XOR]
    step with xor_row_loop_spec randoms width j s 0#usize (by simp)
      (by have : (j.val + 1) * width.val ≤ (n.val - 1) * width.val :=
            Nat.mul_le_mul_right _ (by omega)
          omega)
      (by simp [hsv]; omega) as ⟨s1, hs1⟩
    step as ⟨shares1, hsh1⟩
    step as ⟨j1, hj1⟩
    step with xor_rows_spec randoms n width shares1 j1 (by omega) (by simp [hsh1, hlen, hj1])
      hr hw (by
        intro q hq
        have hv1 : vals shares1 = vals shares ++ [s1.val] := by simp [vals, hsh1]
        have hvl : (vals shares).length = j.val := by simp [vals, hlen]
        rw [hv1]
        by_cases hqj : q < j.val
        · rw [List.getD_append _ _ _ _ (by omega)]; exact hsh q hqj
        · have : q = j.val := by omega
          subst this
          rw [List.getD_append_right _ _ _ _ (by omega), hvl, Nat.sub_self]
          simp only [List.getD_cons_zero, hs1, hsv, row, List.range_eq_range', Nat.sub_zero]
          rfl) as ⟨r, hr1, hr2⟩
    exact ⟨hr1, hr2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val + 1 = n.val := by scalar_tac
    exact ⟨by omega, fun q hq => hsh q (by omega)⟩
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

theorem xor_random_len_spec (w n : Usize) (hn : 1 ≤ n.val) (h : (n.val - 1) * w.val ≤ Usize.max) :
    keyshare_core.sharing.xor_random_len w n ⦃ r => r.val = (n.val - 1) * w.val ⦄ := by
  unfold keyshare_core.sharing.xor_random_len
  step as ⟨i, hi⟩
  step as ⟨r, hr⟩
  rw [hr, hi]

/-- **`split_xor`.** With `n ≥ 1` and `(n - 1) · secret.length` random bytes,
the extracted `split_xor` returns `n` shares: share `q < n - 1` is `[0]`
followed by random row `q`, and the last is `[0]` followed by `last_share`.
Otherwise it returns an error. It never panics. -/
theorem split_xor_spec (secret randoms : Slice U8) (n : Usize)
    (hsec : secret.length + 1 ≤ Usize.max) (hover : (n.val - 1) * secret.length ≤ Usize.max) :
    keyshare_core.sharing.split_xor secret randoms n ⦃ r =>
      match r with
      | .Ok shares => 1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length ∧
          shares.val.length = n.val ∧
          (∀ q < n.val - 1, (vals shares).getD q [] = 0#u8 :: row randoms.val secret.length q) ∧
          (vals shares).getD (n.val - 1) [] =
            0#u8 :: outVal (keyshare_core.xor.last_share secret randoms)
      | .Err _ => ¬ (1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length) ⦄ := by
  unfold keyshare_core.sharing.split_xor
  if h0 : n = 0#usize then
    simp only [h0, ite_true, WP.spec_ok]; simp
  else
    simp only [h0, ite_false]
    have hn : 1 ≤ n.val := by scalar_tac
    step with xor_random_len_spec (Slice.len secret) n hn (by simpa using hover) as ⟨len, hlen⟩
    if h3 : Slice.len randoms != len then
      simp only [h3, ite_true, WP.spec_ok]
      intro ⟨_, hc⟩
      simp only [bne_iff_ne, ne_eq] at h3
      apply h3; scalar_tac
    else
      simp only [h3, Bool.false_eq_true, ite_false]
      have hc : randoms.length = (n.val - 1) * secret.length := by
        simp only [bne_iff_ne, ne_eq, Decidable.not_not] at h3
        have := congrArg UScalar.val h3; simp at this hlen; simp only [Slice.length]; rw [this, hlen]
      step with xor_rows_spec randoms n (Slice.len secret) (alloc.vec.Vec.new _) 0#usize
        (by simp; omega) (by simp) (by simp [hc]) (by simpa using hsec) (by simp) as ⟨rows, hr1, hr2⟩
      obtain ⟨tail, htail, ht1, _⟩ := spec_ok (last_share_spec secret randoms)
      rw [htail]
      step as ⟨hs, hhs⟩
      have hhsv : hs.val = [0#u8] := by
        rw [hhs, Array.val_to_slice, Array.make_val]; simp [keyshare_core.sharing.XOR]
      step with with_header_spec hs (alloc.vec.Vec.deref tail) (by
        have h2 : hs.val.length = 1 := by rw [hhsv]; rfl
        have : (alloc.vec.Vec.deref tail).val.length = secret.val.length := by
          rw [deref_val]; simpa [Slice.length] using ht1
        simp only [Slice.length] at hsec ⊢; omega) as ⟨v, hv⟩
      step as ⟨shares1, hsh1⟩
      simp only [lift, alloc.vec.Vec.deref_mut]
      step with sharing_wipe_spec
      have hv1 : vals shares1 = vals rows ++ [v.val] := by simp [vals, hsh1]
      have hvl : (vals rows).length = n.val - 1 := by simp [vals, hr1]
      refine ⟨hn, hc, by simp [hsh1, hr1]; omega, fun q hq => ?_, ?_⟩
      · rw [hv1, List.getD_append _ _ _ _ (by omega)]; exact hr2 q hq
      · rw [hv1, List.getD_append_right _ _ _ _ (by omega), hvl, Nat.sub_self]
        simp only [List.getD_cons_zero, hv, hhsv, deref_val, outVal_ok]
        rfl

end KeyshareCode
