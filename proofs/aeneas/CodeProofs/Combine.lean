/-
  `sharing::combine`: well-formed shares are accepted, and whatever it returns
  is right when at most (n - t) / 2 shares are corrupted.
-/
import CodeProofs.Split

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### The input encoding -/

theorem flatten_getD (L : Nat) (d : U8) : ∀ (ins : List (List U8)), (∀ s ∈ ins, s.length = L) →
    ∀ j k, j < ins.length → k < L → ins.flatten.getD (j * L + k) d = (ins.getD j []).getD k d := by
  intro ins
  induction ins with
  | nil => intro _ j k hj; simp at hj
  | cons s rest ih =>
    intro hu j k hj hk
    have hs : s.length = L := hu s (by simp)
    cases j with
    | zero =>
      simp only [List.flatten_cons, Nat.zero_mul, Nat.zero_add, List.getD_cons_zero]
      rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega), ← List.getD_eq_getElem?_getD]
    | succ j =>
      simp only [List.flatten_cons, List.getD_cons_succ]
      rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by rw [hs, Nat.succ_mul]; omega),
        ← List.getD_eq_getElem?_getD, hs, show (j + 1) * L + k - L = j * L + k by
          rw [Nat.succ_mul]; omega]
      exact ih (fun s' h' => hu s' (by simp [h'])) j k (by simpa using hj) hk

theorem flatten_length (L : Nat) : ∀ (ins : List (List U8)), (∀ s ∈ ins, s.length = L) →
    ins.flatten.length = ins.length * L := by
  intro ins hu
  induction ins with
  | nil => simp
  | cons s rest ih =>
    simp only [List.flatten_cons, List.length_append, List.length_cons]
    rw [hu s (by simp), ih (fun s' h' => hu s' (by simp [h']))]; rw [Nat.succ_mul]; omega

/-! ### `check_lengths` -/

theorem check_lengths_loop_spec (bytes : Slice U8) (lens : Slice Usize) (len total j : Usize)
    (hl : ∀ q < lens.length, (lens.val.getD q 0#usize).val = len.val)
    (hb : bytes.length = lens.length * len.val) (hj : j.val ≤ lens.length)
    (ht : total.val = j.val * len.val) :
    keyshare_core.sharing.check_lengths_loop bytes lens len total j ⦃ r =>
      r = .Ok len ⦄ := by
  unfold keyshare_core.sharing.check_lengths_loop
  if h : j < Slice.len lens then
    simp only [h, ite_true]
    have hjl : j.val < lens.length := by scalar_tac
    step as ⟨l, hl'⟩
    have hlv : l.val = len.val := by
      have := hl j.val hjl
      rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simpa [Slice.length] using hjl)] at this
      simp at this; rw [hl']; exact this
    have hne : ¬ (l != len) = true := by
      simp only [bne_iff_ne, ne_eq, Decidable.not_not]; scalar_tac
    simp only [hne, Bool.false_eq_true, ite_false]
    have hmul : (j.val + 1) * len.val ≤ lens.length * len.val := Nat.mul_le_mul_right _ (by omega)
    step as ⟨rem, hrem⟩
    have hlt : ¬ rem < len := by
      rw [Nat.add_mul, Nat.one_mul] at hmul; scalar_tac
    simp only [hlt, ite_false]
    step as ⟨total1, ht1⟩
    step as ⟨j1, hj1⟩
    step with check_lengths_loop_spec bytes lens len total1 j1 hl hb (by omega)
      (by rw [ht1, hj1, ht, Nat.add_mul, Nat.one_mul])
    assumption
  else
    simp only [h, ite_false]
    have : j.val = lens.length := by scalar_tac
    have hne : ¬ (total != Slice.len bytes) = true := by
      simp only [bne_iff_ne, ne_eq, Decidable.not_not]; scalar_tac
    simp [hne]
termination_by lens.length - j.val
decreasing_by all_goals scalar_tac

theorem check_lengths_spec (bytes : Slice U8) (lens : Slice Usize) (len : Usize)
    (hn : 0 < lens.length) (hl : ∀ q < lens.length, (lens.val.getD q 0#usize).val = len.val)
    (hb : bytes.length = lens.length * len.val) :
    keyshare_core.sharing.check_lengths bytes lens ⦃ r => r = .Ok len ⦄ := by
  unfold keyshare_core.sharing.check_lengths
  step as ⟨l0, hl0⟩
  have : l0 = len := by
    have := hl 0 hn
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simpa [Slice.length] using hn)] at this
    simp at this; apply UScalar.eq_of_val_eq; rw [hl0]; exact this
  subst this
  step with check_lengths_loop_spec bytes lens l0 0#usize 0#usize hl hb (by simp) (by simp)
  assumption

/-! ### Headers -/

/-- Byte `k` of share `q` in the flat input. -/
def B (bytes : Slice U8) (len q k : Nat) : U8 := bytes.val.getD (q * len + k) 0#u8

theorem index_B (bytes : Slice U8) (len q k : Nat) (i : Usize) (hi : i.val = q * len + k)
    (h : q * len + k < bytes.length) : bytes.val[i.val]'(by simpa [Slice.length] using hi ▸ h) = B bytes len q k := by
  simp only [B, List.getD_eq_getElem?_getD, hi]
  rw [List.getElem?_eq_getElem (by simpa [Slice.length] using h)]; rfl

theorem check_header_shamir (bytes : Slice U8) (len j : Usize) (h2 : 2 ≤ len.val)
    (hb : (j.val + 1) * len.val ≤ bytes.length) (h0 : B bytes len.val 0 0 = 1#u8)
    (hk : B bytes len.val j.val 0 = 1#u8) (hx : B bytes len.val j.val 1 ≠ 0#u8) :
    keyshare_core.sharing.check_header bytes len j ⦃ r => r = .Ok () ⦄ := by
  unfold keyshare_core.sharing.check_header
  have hb' : j.val * len.val + 1 < bytes.length := by rw [Nat.add_mul, Nat.one_mul] at hb; omega
  have hlen0 : ¬ len = 0#usize := by scalar_tac
  simp only [hlen0, ite_false]
  step as ⟨i, hi⟩
  step as ⟨kind, hkind⟩
  have hkv : kind = 1#u8 := by
    rw [hkind, index_B bytes len.val j.val 0 i (by omega) (by omega)]; exact hk
  subst hkv
  simp only [keyshare_core.sharing.XOR, keyshare_core.sharing.THRESHOLD]
  simp only [show ¬ ((1#u8 : U8) = 0#u8) by decide, ite_false, bne_self_eq_false, Bool.false_eq_true]
  step as ⟨k0, hk0⟩
  have hk0v : k0 = 1#u8 := by
    rw [hk0, ← h0]; simp only [B, Nat.zero_mul, Nat.add_zero, List.getD_eq_getElem?_getD]
    rw [List.getElem?_eq_getElem (by simp [Slice.length] at hb'; omega)]; rfl
  subst hk0v
  simp only [bne_self_eq_false, Bool.false_eq_true, ite_false]
  have hlt : ¬ len < 2#usize := by scalar_tac
  simp only [hlt, ite_false]
  step as ⟨i2, hi2⟩
  step as ⟨x, hxv⟩
  have : x ≠ 0#u8 := by
    rw [hxv, index_B bytes len.val j.val 1 i2 (by omega) (by omega)]; exact hx
  simp [this]

theorem check_header_xor (bytes : Slice U8) (len j : Usize) (h1 : 1 ≤ len.val)
    (hb : (j.val + 1) * len.val ≤ bytes.length) (h0 : B bytes len.val 0 0 = 0#u8)
    (hk : B bytes len.val j.val 0 = 0#u8) :
    keyshare_core.sharing.check_header bytes len j ⦃ r => r = .Ok () ⦄ := by
  unfold keyshare_core.sharing.check_header
  have hb' : j.val * len.val < bytes.length := by rw [Nat.add_mul, Nat.one_mul] at hb; omega
  have hlen0 : ¬ len = 0#usize := by scalar_tac
  simp only [hlen0, ite_false]
  step as ⟨i, hi⟩
  step as ⟨kind, hkind⟩
  have hkv : kind = 0#u8 := by
    rw [hkind, index_B bytes len.val j.val 0 i (by omega) (by omega)]; exact hk
  subst hkv
  simp only [keyshare_core.sharing.XOR, ite_true]
  step as ⟨k0, hk0⟩
  have hk0v : k0 = 0#u8 := by
    rw [hk0, ← h0]; simp only [B, Nat.zero_mul, Nat.add_zero, List.getD_eq_getElem?_getD]
    rw [List.getElem?_eq_getElem (by simp [Slice.length] at hb'; omega)]; rfl
  subst hk0v
  simp

theorem check_headers_loop_spec (bytes : Slice U8) (n len j : Usize) (hj : j.val ≤ n.val)
    (hb : n.val * len.val ≤ bytes.length)
    (hh : ∀ q, q < n.val → ∀ jj : Usize, jj.val = q →
      keyshare_core.sharing.check_header bytes len jj ⦃ r => r = .Ok () ⦄) :
    keyshare_core.sharing.check_headers_loop bytes n len j ⦃ r => r = .Ok () ⦄ := by
  unfold keyshare_core.sharing.check_headers_loop
  if h : j < n then
    simp only [h, ite_true]
    obtain ⟨r, hr, hr'⟩ := spec_ok (hh j.val (by scalar_tac) j rfl)
    rw [hr]; subst hr'
    try simp only [bind_tc_ok]
    step as ⟨j1, hj1⟩
    step with check_headers_loop_spec bytes n len j1 (by scalar_tac) hb hh
    assumption
  else
    simp [h]
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

/-! ### `gather` -/

/-- The data of shares `0 .. j`, one after another (header of `skip` bytes
dropped, `w` data bytes each). -/
def gatherList (bytes : Slice U8) (len skip w j : Nat) : List U8 :=
  (List.range j).flatMap (fun q => (List.range w).map (fun i => B bytes len q (skip + i)))

theorem gatherList_succ (bytes : Slice U8) (len skip w j : Nat) :
    gatherList bytes len skip w (j + 1) =
      gatherList bytes len skip w j ++ (List.range w).map (fun i => B bytes len j (skip + i)) := by
  simp [gatherList, List.range_succ, List.flatMap_append]

theorem gatherList_length (bytes : Slice U8) (len skip w j : Nat) :
    (gatherList bytes len skip w j).length = j * w := by
  induction j with
  | zero => simp [gatherList]
  | succ j ih => rw [gatherList_succ]; simp [ih, Nat.succ_mul]

theorem gatherList_getD (bytes : Slice U8) (len skip w : Nat) :
    ∀ j q i, q < j → i < w →
      (gatherList bytes len skip w j).getD (q * w + i) 0#u8 = B bytes len q (skip + i) := by
  intro j
  induction j with
  | zero => intro q i hq; omega
  | succ j ih =>
    intro q i hq hi
    rw [gatherList_succ, List.getD_eq_getElem?_getD]
    by_cases hqj : q < j
    · have : q * w + i < (gatherList bytes len skip w j).length := by
        rw [gatherList_length]
        have : (q + 1) * w ≤ j * w := Nat.mul_le_mul_right _ (by omega)
        rw [Nat.succ_mul] at this; omega
      rw [List.getElem?_append_left this, ← List.getD_eq_getElem?_getD]
      exact ih q i hqj hi
    · have hq' : q = j := by omega
      subst hq'
      rw [List.getElem?_append_right (by rw [gatherList_length]; omega), gatherList_length,
        show q * w + i - q * w = i by omega]
      simp [List.getElem?_map, List.getElem?_range hi]

theorem gather_inner_spec (bytes : Slice U8) (len skip w : Usize) (out : alloc.vec.Vec U8)
    (j i : Usize) (hi : i.val ≤ w.val) (hw : skip.val + w.val ≤ len.val)
    (hb : (j.val + 1) * len.val ≤ bytes.length)
    (ho : out.val.length + (w.val - i.val) ≤ Usize.max) :
    keyshare_core.sharing.gather_loop0_loop0 bytes len skip w out j i ⦃ r =>
      r.val = out.val ++ (List.range' i.val (w.val - i.val)).map (fun i' => B bytes len.val j.val (skip.val + i')) ⦄ := by
  unfold keyshare_core.sharing.gather_loop0_loop0
  if h : i < w then
    simp only [h, ite_true]
    have hiw : i.val < w.val := by scalar_tac
    have hidx : j.val * len.val + (skip.val + i.val) < bytes.length := by
      rw [Nat.add_mul, Nat.one_mul] at hb; omega
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨a, ha⟩
    step as ⟨out1, hout1⟩
    step as ⟨i5, hi5⟩
    step with gather_inner_spec bytes len skip w out1 j i5 (by omega) hw hb
      (by simp only [hout1, List.length_append, List.length_singleton]; omega) as ⟨r, hr⟩
    rw [hr, hout1, hi5]
    rw [show w.val - i.val = (w.val - (i.val + 1)) + 1 by omega, List.range'_succ]
    simp only [List.map_cons, List.append_assoc, List.cons_append, List.nil_append]
    congr 2
    rw [ha, index_B bytes len.val j.val (skip.val + i.val) i3 (by omega) hidx]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : w.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by w.val - i.val
decreasing_by all_goals scalar_tac

theorem gather_outer_spec (bytes : Slice U8) (n len skip w : Usize) (out : alloc.vec.Vec U8)
    (j : Usize) (hj : j.val ≤ n.val) (hw : skip.val + w.val ≤ len.val)
    (hb : n.val * len.val ≤ bytes.length) (hout : out.val = gatherList bytes len.val skip.val w.val j.val)
    (hmax : n.val * w.val ≤ Usize.max) :
    keyshare_core.sharing.gather_loop0 bytes n len skip w out j ⦃ r =>
      r.val = gatherList bytes len.val skip.val w.val n.val ⦄ := by
  unfold keyshare_core.sharing.gather_loop0
  if h : j < n then
    simp only [h, ite_true]
    have hjn : j.val < n.val := by scalar_tac
    have hb' : (j.val + 1) * len.val ≤ bytes.length :=
      le_trans (Nat.mul_le_mul_right _ (by omega)) hb
    have hol : out.val.length = j.val * w.val := by rw [hout, gatherList_length]
    have hjw : (j.val + 1) * w.val ≤ n.val * w.val := Nat.mul_le_mul_right _ (by omega)
    step with gather_inner_spec bytes len skip w out j 0#usize (by simp) hw hb'
      (by rw [hol]; rw [Nat.add_mul, Nat.one_mul] at hjw; simp; omega) as ⟨o1, ho1⟩
    step as ⟨j1, hj1⟩
    step with gather_outer_spec bytes n len skip w o1 j1 (by omega) hw hb
      (by rw [ho1, hout, hj1, gatherList_succ]; simp [List.range_eq_range']) hmax
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = n.val := by scalar_tac
    rw [hout, this]
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

theorem sharing_gather_spec (bytes : Slice U8) (n len skip : Usize) (hs : skip.val ≤ len.val)
    (hb : n.val * len.val ≤ bytes.length) :
    keyshare_core.sharing.gather bytes n len skip ⦃ r =>
      r.val = gatherList bytes len.val skip.val (len.val - skip.val) n.val ⦄ := by
  unfold keyshare_core.sharing.gather
  step as ⟨w, hw⟩
  have hmax : n.val * w.val ≤ Usize.max := by
    have : n.val * w.val ≤ n.val * len.val := Nat.mul_le_mul_left _ (by omega)
    have : bytes.length ≤ Usize.max := by simp [Slice.length]
    omega
  step with gather_outer_spec bytes n len skip w (alloc.vec.Vec.new U8) 0#usize (by simp)
    (by omega) hb (by simp [gatherList]) hmax as ⟨r, hr⟩
  rw [hr, hw]

/-! ### `points` -/

/-- The evaluation point of share `q`. -/
def X (bytes : Slice U8) (len q : Nat) : U8 := B bytes len q 1

theorem points_loop_spec (bytes : Slice U8) (n len : Usize) (seen : Array Bool 256#usize)
    (xs : alloc.vec.Vec U8) (j : Usize) (h2 : 2 ≤ len.val) (hb : n.val * len.val ≤ bytes.length)
    (hj : j.val ≤ n.val)
    (hd : ∀ q < n.val, ∀ q' < n.val, q ≠ q' → X bytes len.val q ≠ X bytes len.val q')
    (hseen : ∀ y, seen.val.getD y false = true → ∃ q < j.val, (X bytes len.val q).val = y)
    (hxs : xs.val = (List.range j.val).map (X bytes len.val)) :
    keyshare_core.sharing.points_loop bytes n len seen xs j ⦃ r =>
      ∃ v, r = .Ok v ∧ v.val = (List.range n.val).map (X bytes len.val) ⦄ := by
  unfold keyshare_core.sharing.points_loop
  if h : j < n then
    simp only [h, ite_true]
    have hjn : j.val < n.val := by scalar_tac
    have hb' : j.val * len.val + 1 < bytes.length := by
      have : (j.val + 1) * len.val ≤ n.val * len.val := Nat.mul_le_mul_right _ (by omega)
      rw [Nat.add_mul, Nat.one_mul] at this; omega
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    step as ⟨x, hx⟩
    have hxX : x = X bytes len.val j.val := by
      rw [hx]; exact index_B bytes len.val j.val 1 i1 (by omega) hb'
    step as ⟨i2, hi2⟩
    have hi2v : i2.val = x.val := by rw [hi2]; simp
    have hi2b : i2.val < 256 := by rw [hi2v]; have := x.hBounds; simp at this ⊢; omega
    step as ⟨bb, hbb⟩
    have hbf : bb = false := by
      cases hbv : bb
      · rfl
      · exfalso
        have hg : seen.val.getD x.val false = true := by
          rw [← hi2v, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simp; omega)]
          simpa [hbb, Array.getElem_Usize_eq] using hbv
        obtain ⟨q, hq, hqx⟩ := hseen x.val hg
        exact hd q (by omega) j.val hjn (by omega) (by rw [hxX] at hqx; exact UScalar.eq_of_val_eq hqx)
    subst hbf
    simp only [Bool.false_eq_true, ite_false]
    step as ⟨i3, hi3⟩
    have hi3v : i3.val = x.val := by rw [hi3]; simp
    step with Array.update_spec seen i3 true (by simp; omega) as ⟨a, ha⟩
    have hxl : xs.val.length < Usize.max := by
      have : bytes.length ≤ Usize.max := by simp [Slice.length]
      have : n.val ≤ n.val * len.val := Nat.le_mul_of_pos_right _ (by omega)
      rw [hxs]; simp; omega
    step as ⟨xs1, hxs1⟩
    step as ⟨j1, hj1⟩
    step with points_loop_spec bytes n len a xs1 j1 h2 hb (by omega) hd (by
        intro y hy
        by_cases hyx : y = x.val
        · exact ⟨j.val, by omega, by rw [← hxX, hyx]⟩
        · have : seen.val.getD y false = true := by
            rw [ha] at hy
            simp only [Array.set_val_eq] at hy
            rw [List.getD_eq_getElem?_getD, List.getElem?_set_ne (by omega)] at hy
            rwa [List.getD_eq_getElem?_getD]
          obtain ⟨q, hq, hqy⟩ := hseen y this
          exact ⟨q, by omega, hqy⟩)
      (by rw [hxs1, hxs, hj1, List.range_succ, List.map_append, hxX]; rfl) as ⟨r, v, h1, h2⟩
    exact ⟨v, h1, h2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = n.val := by scalar_tac
    exact ⟨xs, rfl, by rw [hxs, this]⟩
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

theorem points_spec (bytes : Slice U8) (n len : Usize) (h2 : 2 ≤ len.val)
    (hb : n.val * len.val ≤ bytes.length)
    (hd : ∀ q < n.val, ∀ q' < n.val, q ≠ q' → X bytes len.val q ≠ X bytes len.val q') :
    keyshare_core.sharing.points bytes n len ⦃ r =>
      ∃ v, r = .Ok v ∧ v.val = (List.range n.val).map (X bytes len.val) ⦄ := by
  unfold keyshare_core.sharing.points
  step with points_loop_spec bytes n len (Array.repeat 256#usize false) (alloc.vec.Vec.new U8)
    0#usize h2 hb (by simp) hd (by
      intro y hy
      rw [Array.repeat_val, List.getD_eq_getElem?_getD, List.getElem?_replicate] at hy
      split at hy <;> simp at hy)
    (by simp) as ⟨r, v, h1, h2⟩
  exact ⟨v, h1, h2⟩

/-! ### `prefix` -/

theorem prefix_loop_spec (xs : Slice U8) (t : Usize) (out : alloc.vec.Vec U8) (j : Usize)
    (ht : t.val ≤ xs.length) (hj : j.val ≤ t.val) (hout : out.val = xs.val.take j.val) :
    keyshare_core.sharing.prefix_loop xs t out j ⦃ r => r.val = xs.val.take t.val ⦄ := by
  unfold keyshare_core.sharing.prefix_loop
  if h : j < t then
    simp only [h, ite_true]
    have hjx : j.val < xs.val.length := by simp [Slice.length] at ht; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨out1, hout1⟩
    step as ⟨j1, hj1⟩
    step with prefix_loop_spec xs t out1 j1 ht (by scalar_tac)
      (by rw [hout1, hout, hj1, ha, List.take_add_one, List.getElem?_eq_getElem hjx]; rfl)
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = t.val := by scalar_tac
    rw [hout, this]
termination_by t.val - j.val
decreasing_by all_goals scalar_tac

theorem prefix_spec (xs : Slice U8) (t : Usize) (ht : t.val ≤ xs.length) :
    keyshare_core.sharing.prefix xs t ⦃ r => r.val = xs.val.take t.val ⦄ := by
  unfold keyshare_core.sharing.prefix
  step with prefix_loop_spec xs t (alloc.vec.Vec.new U8) 0#usize ht (by simp) (by simp)
  assumption

/-! ### `recover_at` as the Lagrange formula -/

/-- The points of byte position `i`: the share points paired with byte `i` of
each share's data (`w` bytes per share in `ys`). -/
def colPts (xs ys : List U8) (w i : Nat) : List (GF8 × GF8) :=
  (gfList xs).zip (column (gfList ys) w i 0 xs.length)

theorem colPts_fst (xs ys : List U8) (w i : Nat) : (colPts xs ys w i).map Prod.fst = gfList xs := by
  unfold colPts
  apply List.map_fst_zip
  rw [column_length, gfList_length]; omega

theorem colPts_length (xs ys : List U8) (w i : Nat) : (colPts xs ys w i).length = xs.length := by
  simp [colPts, List.length_zip, column_length, gfList_length]

theorem colPts_mem (xs ys : List U8) (w i j : Nat) (hj : j < xs.length) :
    ((gfList xs).getD j 0, (gfList ys).getD (j * w + i) 0) ∈ colPts xs ys w i := by
  rw [← column_getD (gfList ys) w i xs.length j hj]
  unfold colPts
  have h1 : j < (gfList xs).length := by rw [gfList_length]; exact hj
  have h2 : j < (column (gfList ys) w i 0 xs.length).length := by rw [column_length]; omega
  rw [List.getD_eq_getElem _ _ h1, List.getD_eq_getElem _ _ h2]
  have := List.getElem_mem (l := (gfList xs).zip (column (gfList ys) w i 0 xs.length))
    (n := j) (by simp [List.length_zip]; omega)
  simpa [List.getElem_zip] using this

/-- **`recover_at` evaluates the Lagrange formula** through each byte
position's points, at `x`, whatever the share data is. -/
theorem recover_at_lagrange (xs ys : Slice U8) (width : Usize) (x : U8)
    (hy : xs.length * width.val ≤ ys.length) (hnd : (gfList xs.val).Nodup) :
    keyshare_core.shamir.recover_at xs ys width x ⦃ out =>
      out.length = width.val ∧ ∀ k < width.val, toGF (out.val.getD k 0#u8) =
        lagrange (colPts xs.val ys.val width.val k) (toGF x) ⦄ := by
  have hP := fun k => lagrange_is_poly (colPts xs.val ys.val width.val k)
  choose f hf1 hf2 using hP
  have hnd' : ∀ k, ((colPts xs.val ys.val width.val k).map Prod.fst).Nodup := fun k => by
    rw [colPts_fst]; exact hnd
  step with recover_at_correct xs ys width x f hy hnd
    (fun k _ => by have := hf1 k; rw [colPts_length] at this; simpa [Slice.length] using this)
    (fun k _ j hj => by
      rw [← hf2]
      exact lagrange_at_point _ (hnd' k) _ _ (colPts_mem _ _ _ _ _ (by simpa [Slice.length] using hj)))
    as ⟨out, h1, h2⟩
  exact ⟨h1, fun k hk => by rw [h2 k hk, ← hf2]⟩

/-! ### `consistent` -/

theorem consistent_inner_spec (ys : Slice U8) (width : Usize) (diff : U8) (j : Usize)
    (v : alloc.vec.Vec U8) (i : Usize) (hv : v.length = width.val)
    (hy : (j.val + 1) * width.val ≤ ys.length) (hi : i.val ≤ width.val) :
    keyshare_core.sharing.consistent_loop0_loop0 ys width diff j v i ⦃ d =>
      (d = 0#u8 ↔ diff = 0#u8 ∧ ∀ i', i.val ≤ i' → i' < width.val →
        v.val.getD i' 0#u8 = ys.val.getD (j.val * width.val + i') 0#u8) ⦄ := by
  unfold keyshare_core.sharing.consistent_loop0_loop0
  if h : i < width then
    simp only [h, ite_true]
    have hiw : i.val < width.val := by scalar_tac
    have hidx : j.val * width.val + i.val < ys.length := by rw [Nat.add_mul, Nat.one_mul] at hy; omega
    step as ⟨a, ha⟩
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨b, hb⟩
    step as ⟨c, hc⟩
    step as ⟨diff1, hdiff1⟩
    step as ⟨i6, hi6⟩
    step with consistent_inner_spec ys width diff1 j v i6 hv hy (by omega) as ⟨d, hd⟩
    have hav : a = v.val.getD i.val 0#u8 := by
      rw [ha, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem]; rfl
    have hbv : b = ys.val.getD (j.val * width.val + i.val) 0#u8 := by
      have hidx' : j.val * width.val + i.val < ys.val.length := by simpa [Slice.length] using hidx
      have hi3' : i3.val = j.val * width.val + i.val := by omega
      rw [hb, List.getD_eq_getElem?_getD]
      simp [hi3', List.getElem?_eq_getElem hidx']
    have hc' : c = a ^^^ b := UScalar.eq_of_val_eq hc
    have hd1' : diff1 = diff ||| c := UScalar.eq_of_val_eq hdiff1
    rw [hd, hd1', U8.or_eq_zero_iff, hc', U8.xor_eq_zero_iff, hav, hbv]
    constructor
    · rintro ⟨⟨h1, h2⟩, h3⟩
      refine ⟨h1, fun i' hi1 hi2' => ?_⟩
      by_cases hii : i' = i.val
      · subst hii; exact h2
      · exact h3 i' (by omega) hi2'
    · rintro ⟨h1, h3⟩
      exact ⟨⟨h1, h3 i.val le_rfl hiw⟩, fun i' hi1 hi2' => h3 i' (by omega) hi2'⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : width.val ≤ i.val := by scalar_tac
    constructor
    · intro hd; exact ⟨hd, fun i' h1 h2 => by omega⟩
    · intro hd; exact hd.1
termination_by width.val - i.val
decreasing_by all_goals scalar_tac

/-- What `consistent` checks for share `j`: every data byte equals the
Lagrange formula through the base points, at the share's point. -/
def OnBase (base xs ys : List U8) (w j : Nat) : Prop :=
  ∀ i < w, lagrange (colPts base ys w i) ((gfList xs).getD j 0) = (gfList ys).getD (j * w + i) 0

theorem consistent_outer_spec (xs ys : Slice U8) (width : Usize) (base : alloc.vec.Vec U8)
    (diff : U8) (j : Usize) (hnd : (gfList base.val).Nodup) (hj : j.val ≤ xs.length)
    (hbase : base.length * width.val ≤ ys.length) (hy : xs.length * width.val ≤ ys.length) :
    keyshare_core.sharing.consistent_loop0 xs ys width base diff j ⦃ d =>
      (d = 0#u8 ↔ diff = 0#u8 ∧ ∀ j', j.val ≤ j' → j' < xs.length →
        OnBase base.val xs.val ys.val width.val j') ⦄ := by
  unfold keyshare_core.sharing.consistent_loop0
  if h : j < Slice.len xs then
    simp only [h, ite_true]
    have hjx : j.val < xs.length := by scalar_tac
    step as ⟨x, hx⟩
    have hxv : toGF x = (gfList xs.val).getD j.val 0 := by
      rw [hx, gfList_getD _ _ (by simpa [Slice.length] using hjx)]
    step with recover_at_lagrange (alloc.vec.Vec.deref base) ys width x
      (by simpa [Slice.length, deref_val] using hbase) (by rw [deref_val]; exact hnd) as ⟨v, hv1, hv2⟩
    step with consistent_inner_spec ys width diff j v 0#usize hv1
      (le_trans (Nat.mul_le_mul_right _ (by omega)) hy) (by simp) as ⟨d1, hd1⟩
    simp only [lift, alloc.vec.Vec.deref_mut]
    step with sharing_wipe_spec
    step as ⟨j1, hj1⟩
    step with consistent_outer_spec xs ys width base d1 j1 hnd (by omega) hbase hy as ⟨d, hd⟩
    rw [hd, hd1]
    have hrow : (∀ i', 0 ≤ i' → i' < width.val →
        v.val.getD i' 0#u8 = ys.val.getD (j.val * width.val + i') 0#u8) ↔
        OnBase base.val xs.val ys.val width.val j.val := by
      unfold OnBase
      constructor
      · intro H i hi
        have := hv2 i hi
        rw [deref_val, hxv] at this
        rw [← this, H i (Nat.zero_le _) hi, ← gfList_getD_any]
      · intro H i _ hi
        apply toGF_inj
        rw [hv2 i hi, deref_val, hxv, H i hi, ← gfList_getD_any]
    simp only [Nat.zero_le, true_implies] at hrow ⊢
    rw [hrow]
    constructor
    · rintro ⟨⟨h1, h2⟩, h3⟩
      refine ⟨h1, fun j' hj1 hj2 => ?_⟩
      by_cases hjj : j' = j.val
      · subst hjj; exact h2
      · exact h3 j' (by omega) hj2
    · rintro ⟨h1, h3⟩
      exact ⟨⟨h1, h3 j.val le_rfl hjx⟩, fun j' hj1 hj2 => h3 j' (by omega) hj2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : xs.length ≤ j.val := by scalar_tac
    constructor
    · intro hd; exact ⟨hd, fun j' h1 h2 => by omega⟩
    · intro hd; exact hd.1
termination_by xs.length - j.val
decreasing_by all_goals scalar_tac

/-- **`consistent`** returns true exactly when every share after the first
`t` lies on the Lagrange formula through the first `t`, at every byte
position. -/
theorem consistent_spec (xs ys : Slice U8) (t width : Usize) (ht : t.val ≤ xs.length)
    (hnd : (gfList (xs.val.take t.val)).Nodup) (hy : xs.length * width.val ≤ ys.length) :
    keyshare_core.sharing.consistent xs ys t width ⦃ b =>
      (b = true ↔ ∀ j', t.val ≤ j' → j' < xs.length →
        OnBase (xs.val.take t.val) xs.val ys.val width.val j') ⦄ := by
  unfold keyshare_core.sharing.consistent
  step with prefix_spec xs t ht as ⟨base, hbase⟩
  have hbl : base.length * width.val ≤ ys.length := by
    have : base.length = t.val := by simp [alloc.vec.Vec.length, hbase]; simp [Slice.length] at ht; omega
    rw [this]; exact le_trans (Nat.mul_le_mul_right _ ht) hy
  step with consistent_outer_spec xs ys width base 0#u8 t (by rw [hbase]; exact hnd) ht hbl hy
    as ⟨d, hd⟩
  rw [hbase] at hd
  simp only [decide_eq_true_eq, hd, true_and]

/-! ### `decode` (Berlekamp–Welch on every byte position) -/

theorem column_loop_spec (ys : Slice U8) (n width i : Usize) (col : alloc.vec.Vec U8) (j : Usize)
    (hi : i.val < width.val) (hy : n.val * width.val ≤ ys.length) (hj : j.val ≤ n.val)
    (hcol : col.val.length + (n.val - j.val) ≤ Usize.max) :
    keyshare_core.sharing.column_loop ys n width i col j ⦃ r =>
      gfList r.val = gfList col.val ++ column (gfList ys.val) width.val i.val j.val n.val ∧
        r.val.length = col.val.length + (n.val - j.val) ⦄ := by
  unfold keyshare_core.sharing.column_loop
  if h : j < n then
    simp only [h, ite_true]
    have hjn : j.val < n.val := by scalar_tac
    have hidx : j.val * width.val + i.val < ys.length := by
      have : (j.val + 1) * width.val ≤ n.val * width.val := Nat.mul_le_mul_right _ (by omega)
      rw [Nat.add_mul, Nat.one_mul] at this; omega
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    step as ⟨y, hy'⟩
    step as ⟨col1, hcol1⟩
    step as ⟨j1, hj1⟩
    step with column_loop_spec ys n width i col1 j1 hi hy (by omega)
      (by simp only [hcol1, List.length_append, List.length_singleton]; omega) as ⟨r, hr1, hr2⟩
    refine ⟨?_, by rw [hr2, hcol1, hj1]; simp; omega⟩
    rw [hr1, hcol1, hj1]
    simp only [column, gfList, List.map_append, List.map_cons, List.map_nil, List.append_assoc,
      List.cons_append, List.nil_append]
    congr 1
    have hhead : toGF y = (gfList ys.val).getD (j.val * width.val + i.val) 0 := by
      rw [gfList_getD _ _ (by simpa [Slice.length] using hidx), hy']
      simp only [hi2, hi1]
    rw [show n.val - j.val = (n.val - (j.val + 1)) + 1 by omega, List.range'_succ,
      List.map_cons, ← gfList, hhead]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : n.val - j.val = 0 := by scalar_tac
    simp [column, this]
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

theorem column_spec (ys : Slice U8) (n width i : Usize) (hi : i.val < width.val)
    (hy : n.val * width.val ≤ ys.length) :
    keyshare_core.sharing.column ys n width i ⦃ r =>
      gfList r.val = column (gfList ys.val) width.val i.val 0 n.val ∧ r.val.length = n.val ⦄ := by
  unfold keyshare_core.sharing.column
  have hn : n.val ≤ Usize.max := by
    have : ys.length ≤ Usize.max := by simp [Slice.length]
    have : n.val ≤ n.val * width.val := Nat.le_mul_of_pos_right _ (by omega)
    omega
  step with column_loop_spec ys n width i (alloc.vec.Vec.new U8) 0#usize hi hy (by simp)
    (by simp; omega) as ⟨r, h1, h2⟩
  exact ⟨by simpa [gfList] using h1, by simpa using h2⟩

theorem mark_loop_spec (xs : Slice U8) (bad : Array Bool 256#usize) (col f : alloc.vec.Vec U8)
    (j : Usize) (hc : col.val.length = xs.length) :
    keyshare_core.sharing.decode_column_loop xs bad col f j ⦃ _ => True ⦄ := by
  unfold keyshare_core.sharing.decode_column_loop
  if h : j < Slice.len xs then
    simp only [h, ite_true]
    have hjx : j.val < col.val.length := by rw [hc]; scalar_tac
    step as ⟨x, hx⟩
    step as ⟨e, he⟩
    step as ⟨c, hcv⟩
    if hne : e != c then
      simp only [hne, ite_true]
      step as ⟨i4, hi4⟩
      have : i4.val < 256 := by rw [hi4]; have := x.hBounds; simp at this ⊢; omega
      step with Array.update_spec bad i4 true (by simp; omega) as ⟨a, ha⟩
      step as ⟨j1, hj1⟩
      step with mark_loop_spec xs a col f j1 hc
    else
      simp only [hne, Bool.false_eq_true, ite_false, bind_tc_ok]
      step as ⟨j1, hj1⟩
      step with mark_loop_spec xs bad col f j1 hc
  else
    simp [h]
termination_by xs.length - j.val
decreasing_by all_goals scalar_tac

theorem wipe_ok (v : Slice U8) : ∃ u, keyshare_core.sharing.wipe v = Result.ok u := by
  obtain ⟨u, hu, -⟩ := spec_ok (sharing_wipe_spec v)
  exact ⟨u, hu⟩

theorem bind_ok_eq {α β} {x : Result α} {g : α → Result β} {a : α} {v : β}
    (hx : x = Result.ok a) (h : (x >>= g) = Result.ok v) : g a = Result.ok v := by
  rw [hx] at h; simpa [bind_tc_ok] using h

theorem ok_ne_err {α β} {a : α} {e : β} : core.result.Result.Err e ≠ core.result.Result.Ok a := by
  intro h; cases h

/-- What a decoded byte satisfies: it is the value at 0 of a polynomial of
degree < t that disagrees with at most (n - t) / 2 of the shares at this byte
position. -/
def Decoded (xs ys : List U8) (w t i : Nat) (s : U8) : Prop :=
  ∃ g : List GF8, g.length ≤ t ∧
    disagreements g (colPts xs ys w i) ≤ (xs.length - t) / 2 ∧ toGF s = horner g 0

theorem decode_column_sound (xs ys : Slice U8) (width i t : Usize) (bad : Array Bool 256#usize)
    (s : U8) (bad' : Array Bool 256#usize) (hi : i.val < width.val)
    (hy : xs.length * width.val ≤ ys.length)
    (H : keyshare_core.sharing.decode_column xs ys width i t bad = Result.ok (some s, bad')) :
    Decoded xs.val ys.val width.val t.val i.val s := by
  unfold keyshare_core.sharing.decode_column at H
  obtain ⟨col, hcol, hc1, hc2⟩ := spec_ok (column_spec ys (Slice.len xs) width i hi (by simpa using hy))
  have H1 := bind_ok_eq hcol H
  obtain ⟨o, ho, H2⟩ := bind_eq_ok H1
  cases o with
  | none =>
    simp only [lift, alloc.vec.Vec.deref_mut] at H2
    have H2' := bind_ok_eq rfl H2
    try dsimp only at H2'
    obtain ⟨u, hu⟩ := wipe_ok col.slice
    have H2'' := bind_ok_eq hu H2'
    simp at H2''
  | some f =>
    obtain ⟨hf, hdf⟩ := bw_sound xs (alloc.vec.Vec.deref col) t f ho
    obtain ⟨e0, he0, hv0⟩ := spec_ok (eval_spec (alloc.vec.Vec.deref f) 0#u8)
    have H3 := bind_ok_eq he0 H2
    obtain ⟨b1, hb1, H4⟩ := bind_eq_ok H3
    simp only [lift, alloc.vec.Vec.deref_mut] at H4
    have H4a := bind_ok_eq rfl H4
    try dsimp only at H4a
    obtain ⟨u, hu⟩ := wipe_ok col.slice
    have H4b := bind_ok_eq hu H4a
    have H4c := bind_ok_eq rfl H4b
    try dsimp only at H4c
    obtain ⟨u2, hu2⟩ := wipe_ok f.slice
    have H6 := bind_ok_eq hu2 H4c
    simp only [Result.ok.injEq, Prod.mk.injEq, Option.some.injEq] at H6
    have hpts : pts xs (alloc.vec.Vec.deref col) = colPts xs.val ys.val width.val i.val := by
      simp only [pts, colPts, deref_val, hc1]; simp [Slice.length]
    rw [hpts] at hdf
    refine ⟨gfList f.val, hf, ?_, ?_⟩
    · simpa [Slice.length] using hdf
    · rw [← H6.1, hv0, deref_val, toGF_zero]

theorem decode_loop_sound (xs ys : Slice U8) (t width : Usize) (bad : Array Bool 256#usize)
    (secret : alloc.vec.Vec U8) (i : Usize) (c : keyshare_core.sharing.Combined)
    (hy : xs.length * width.val ≤ ys.length) (hn : 1 ≤ xs.length) (ht : t.val ≤ xs.length)
    (hi : i.val ≤ width.val) (hsl : secret.val.length = i.val)
    (hs : ∀ k < i.val, Decoded xs.val ys.val width.val t.val k (secret.val.getD k 0#u8))
    (H : keyshare_core.sharing.decode_loop xs ys t width bad secret i = Result.ok (.Ok c)) :
    c.secret.val.length = width.val ∧
      ∀ k < width.val, Decoded xs.val ys.val width.val t.val k (c.secret.val.getD k 0#u8) := by
  unfold keyshare_core.sharing.decode_loop at H
  split at H
  · rename_i h
    have hiw : i.val < width.val := by scalar_tac
    obtain ⟨⟨o, bad1⟩, hdc, H1⟩ := bind_eq_ok H
    cases o with
    | none =>
      try dsimp only at H1
      simp only [lift, alloc.vec.Vec.deref_mut] at H1
      have H1' := bind_ok_eq rfl H1
      try dsimp only at H1'
      obtain ⟨u, hu⟩ := wipe_ok secret.slice
      have H1'' := bind_ok_eq hu H1'
      simp at H1''
    | some s =>
      try dsimp only at H1
      have hd := decode_column_sound xs ys width i t bad s bad1 hiw hy hdc
      have hwmax : width.val ≤ Usize.max := by
        have : ys.length ≤ Usize.max := by simp [Slice.length]
        have : width.val ≤ xs.length * width.val := Nat.le_mul_of_pos_left _ hn
        omega
      obtain ⟨secret1, hsec1, hsv1⟩ := spec_ok (alloc.vec.Vec.push_spec secret s (by
        simp [alloc.vec.Vec.length, hsl]; omega))
      have H2 := bind_ok_eq hsec1 H1
      obtain ⟨i1, hi1, hiv1⟩ := spec_ok (Usize.add_spec (x := i) (y := 1#usize) (by simp; omega))
      have H3 := bind_ok_eq hi1 H2
      have hsv1' : secret1.val = secret.val ++ [s] := by simpa using hsv1
      exact decode_loop_sound xs ys t width bad1 secret1 i1 c hy hn ht (by simp at hiv1; omega)
        (by rw [hsv1']; simp [hsl]; simp at hiv1; omega)
        (by
          intro k hk
          rw [hsv1']
          by_cases hki : k < i.val
          · rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega),
              ← List.getD_eq_getElem?_getD]
            exact hs k hki
          · have : k = i.val := by simp at hiv1; omega
            subst this
            rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega), hsl]
            simpa using hd) H3
  · rename_i h
    have hiw : i.val = width.val := by scalar_tac
    obtain ⟨bs, hbs, H1⟩ := bind_eq_ok H
    obtain ⟨i3, hi3, -⟩ := spec_ok (Usize.sub_spec (x := Slice.len xs) (y := t) (by simpa using ht))
    have H2 := bind_ok_eq hi3 H1
    obtain ⟨i4, hi4, -⟩ := spec_ok (Usize.div_spec (x := i3) (y := 2#usize) (by simp))
    have H3 := bind_ok_eq hi4 H2
    split at H3
    · simp only [lift, alloc.vec.Vec.deref_mut] at H3
      have H3' := bind_ok_eq rfl H3
      try dsimp only at H3'
      obtain ⟨u, hu⟩ := wipe_ok secret.slice
      have H3'' := bind_ok_eq hu H3'
      simp at H3''
    · simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at H3
      subst H3
      exact ⟨by simp [hsl, hiw], fun k hk => hs k (by omega)⟩
termination_by width.val - i.val
decreasing_by all_goals (simp at hiv1; omega)

theorem decode_sound (xs ys : Slice U8) (t width : Usize) (c : keyshare_core.sharing.Combined)
    (hy : xs.length * width.val ≤ ys.length) (hn : 1 ≤ xs.length) (ht : t.val ≤ xs.length)
    (H : keyshare_core.sharing.decode xs ys t width = Result.ok (.Ok c)) :
    c.secret.val.length = width.val ∧
      ∀ k < width.val, Decoded xs.val ys.val width.val t.val k (c.secret.val.getD k 0#u8) := by
  unfold keyshare_core.sharing.decode at H
  exact decode_loop_sound xs ys t width _ _ 0#usize c hy hn ht (by simp) (by simp)
    (fun k hk => by simp at hk) H

/-! ### The fast path -/

theorem colPts_mem_inv (xs ys : List U8) (w i : Nat) (p : GF8 × GF8)
    (h : p ∈ colPts xs ys w i) :
    ∃ j < xs.length, p = ((gfList xs).getD j 0, (gfList ys).getD (j * w + i) 0) := by
  obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp h
  have hjl : j < xs.length := by rw [colPts_length] at hj; exact hj
  refine ⟨j, hjl, ?_⟩
  rw [← column_getD (gfList ys) w i xs.length j hjl]
  have h1 : j < (gfList xs).length := by rw [gfList_length]; exact hjl
  have h2 : j < (column (gfList ys) w i 0 xs.length).length := by rw [column_length]; omega
  simp only [colPts, List.getElem_zip]
  rw [List.getD_eq_getElem _ _ h1, List.getD_eq_getElem _ _ h2]

theorem disagreements_zero (g : List GF8) (pts : List (GF8 × GF8))
    (h : ∀ p ∈ pts, horner g p.1 = p.2) : disagreements g pts = 0 := by
  unfold disagreements
  rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
  intro p hp; simp [h p hp]

theorem gfList_take_getD (l : List U8) (t j : Nat) (hj : j < t) :
    (gfList (l.take t)).getD j 0 = (gfList l).getD j 0 := by
  simp [gfList, List.getD_eq_getElem?_getD, List.getElem?_take, hj]

/-- On the fast path, each output byte is decoded: the Lagrange polynomial
through the first `t` shares agrees with every share. -/
theorem fast_path_decoded (xs ys : List U8) (w t i : Nat) (ht : t ≤ xs.length)
    (hnd : (gfList (xs.take t)).Nodup) (hon : ∀ j', t ≤ j' → j' < xs.length → OnBase (xs.take t) xs ys w j')
    (hi : i < w) (s : U8) (hs : toGF s = lagrange (colPts (xs.take t) ys w i) 0) :
    Decoded xs ys w t i s := by
  obtain ⟨g, hg1, hg2⟩ := lagrange_is_poly (colPts (xs.take t) ys w i)
  have hnd' : ((colPts (xs.take t) ys w i).map Prod.fst).Nodup := by rw [colPts_fst]; exact hnd
  refine ⟨g, by rw [colPts_length] at hg1; simpa [ht] using hg1, ?_, by rw [hs, hg2]⟩
  rw [disagreements_zero]; · exact Nat.zero_le _
  intro p hp
  obtain ⟨j, hj, rfl⟩ := colPts_mem_inv xs ys w i p hp
  rw [← hg2]
  by_cases hjt : j < t
  · have := colPts_mem (xs.take t) ys w i j (by simp; omega)
    rw [gfList_take_getD _ _ _ hjt] at this
    exact lagrange_at_point _ hnd' _ _ this
  · exact hon j (by omega) hj i hi

/-! ### `combine_shamir` -/

/-- The flat input holds `n` threshold shares of length `len ≥ 2`, with
distinct non-zero points. -/
structure ShamirInput (bytes : Slice U8) (n len : Nat) : Prop where
  two : 2 ≤ len
  size : bytes.length = n * len
  kind : ∀ q < n, B bytes len q 0 = 1#u8
  point : ∀ q < n, X bytes len q ≠ 0#u8
  distinct : ∀ q < n, ∀ q' < n, q ≠ q' → X bytes len q ≠ X bytes len q'

/-- The points of the shares. -/
def xsOf (bytes : Slice U8) (n len : Nat) : List U8 := (List.range n).map (X bytes len)

/-- The data of the shares, one after another. -/
def ysOf (bytes : Slice U8) (n len : Nat) : List U8 := gatherList bytes len 2 (len - 2) n

theorem xsOf_nodup (bytes : Slice U8) (n len : Nat) (hin : ShamirInput bytes n len) :
    (gfList (xsOf bytes n len)).Nodup := by
  unfold gfList xsOf
  rw [List.map_map, List.nodup_map_iff_inj_on List.nodup_range]
  intro a ha b hb hab
  by_contra hne
  exact hin.distinct a (List.mem_range.mp ha) b (List.mem_range.mp hb) hne (toGF_inj hab)

theorem xsOf_length (bytes : Slice U8) (n len : Nat) : (xsOf bytes n len).length = n := by
  simp [xsOf]

theorem thr_t (thr : Option Usize) (n : Usize) :
    (match thr with | none => ok n | some t1 => ok t1 : Result Usize) = ok (thr.getD n) := by
  cases thr <;> rfl

theorem combine_shamir_sound (bytes : Slice U8) (n len : Usize) (thr : Option Usize)
    (c : keyshare_core.sharing.Combined) (hin : ShamirInput bytes n.val len.val)
    (H : keyshare_core.sharing.combine_shamir bytes n len thr = ok (.Ok c)) :
    1 ≤ (thr.getD n).val ∧ (thr.getD n).val ≤ n.val ∧ c.secret.val.length = len.val - 2 ∧
      ∀ i < len.val - 2, Decoded (xsOf bytes n.val len.val) (ysOf bytes n.val len.val)
        (len.val - 2) (thr.getD n).val i (c.secret.val.getD i 0#u8) := by
  unfold keyshare_core.sharing.combine_shamir at H
  have hb : n.val * len.val ≤ bytes.length := by rw [hin.size]
  obtain ⟨r, hr, xs, rfl, hxs⟩ := spec_ok (points_spec bytes n len hin.two hb hin.distinct)
  have H1 := bind_ok_eq hr H
  simp only at H1
  obtain ⟨t, htm, H2⟩ := bind_eq_ok H1
  have ht : thr.getD n = t := by
    cases thr <;> simp at htm <;> simp [htm]
  rw [ht]
  split at H2
  · simp at H2
  rename_i ht0
  split at H2
  · simp at H2
  rename_i hnt
  have ht1 : 1 ≤ t.val := by scalar_tac
  have htn : t.val ≤ n.val := by scalar_tac
  obtain ⟨width, hw, hwv, -⟩ := spec_ok (UScalar.sub_spec (x := len) (y := 2#usize) (by simp; exact hin.two))
  have H3 := bind_ok_eq hw H2
  obtain ⟨ys, hys, hysv⟩ := spec_ok (sharing_gather_spec bytes n len 2#usize (by simp; exact hin.two) hb)
  have H4 := bind_ok_eq hys H3
  have hxsl : xs.val.length = n.val := by rw [hxs]; simp
  have hysl : ys.val.length = n.val * width.val := by
    rw [hysv, gatherList_length]; simp [hwv]
  have hxsv : (alloc.vec.Vec.deref xs).val = xsOf bytes n.val len.val := by rw [deref_val, hxs]; rfl
  have hysv' : (alloc.vec.Vec.deref ys).val = ysOf bytes n.val len.val := by
    rw [deref_val, hysv]; simp [ysOf]
  have hnd : (gfList (xsOf bytes n.val len.val)).Nodup := xsOf_nodup bytes n.val len.val hin
  have hndt : (gfList ((xsOf bytes n.val len.val).take t.val)).Nodup :=
    List.Nodup.sublist ((List.take_sublist _ _).map _) hnd
  have hy : (alloc.vec.Vec.deref xs).length * width.val ≤ (alloc.vec.Vec.deref ys).length := by
    simp only [Slice.length, deref_val, hxsl, hysl]; simp
  obtain ⟨b, hbr, hbv⟩ := spec_ok (consistent_spec (alloc.vec.Vec.deref xs) (alloc.vec.Vec.deref ys) t
    width (by simp [Slice.length, deref_val, hxsl]; exact htn) (by rw [hxsv]; exact hndt) hy)
  have H5 := bind_ok_eq hbr H4
  rw [hxsv, hysv'] at hbv
  simp only [Slice.length, hxsv, xsOf_length] at hbv
  have hwl : width.val = len.val - 2 := by rw [hwv]; rfl
  split at H5
  · rename_i hbt
    have hon := (hbv.mp hbt)
    obtain ⟨base, hbase, hbasev⟩ := spec_ok (prefix_spec (alloc.vec.Vec.deref xs) t
      (by simp [Slice.length, deref_val, hxsl]; exact htn))
    have H6 := bind_ok_eq hbase H5
    rw [hxsv] at hbasev
    have hbl : (alloc.vec.Vec.deref base).length * width.val ≤ (alloc.vec.Vec.deref ys).length := by
      simp only [Slice.length, deref_val, hbasev, hysl, List.length_take, xsOf_length]
      exact Nat.mul_le_mul_right _ (by omega)
    obtain ⟨sec, hsec, hs1, hs2⟩ := spec_ok (recover_at_lagrange (alloc.vec.Vec.deref base)
      (alloc.vec.Vec.deref ys) width 0#u8 hbl (by rw [deref_val, hbasev]; exact hndt))
    have H7 := bind_ok_eq hsec H6
    simp only [lift, alloc.vec.Vec.deref_mut] at H7
    have H8 := bind_ok_eq rfl H7
    try dsimp only at H8
    obtain ⟨u, hu⟩ := wipe_ok ys.slice
    have H9 := bind_ok_eq hu H8
    simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at H9
    subst H9
    refine ⟨ht1, htn, by simpa [alloc.vec.Vec.length, hwl] using hs1, fun i hi => ?_⟩
    have := hs2 i (by omega)
    rw [deref_val, hbasev, hysv', toGF_zero] at this
    rw [hwl] at this
    exact fast_path_decoded _ _ _ _ _ (by rw [xsOf_length]; exact htn) hndt
      (by rw [← hwl, xsOf_length]; exact hon) hi _ this
  · obtain ⟨r1, hr1, H6⟩ := bind_eq_ok H5
    simp only [lift, alloc.vec.Vec.deref_mut] at H6
    have H7 := bind_ok_eq rfl H6
    try dsimp only at H7
    obtain ⟨u, hu⟩ := wipe_ok ys.slice
    have H8 := bind_ok_eq hu H7
    simp only [Result.ok.injEq] at H8
    subst H8
    have hn1 : 1 ≤ (alloc.vec.Vec.deref xs).length := by
      simp [Slice.length, deref_val, hxsl]; omega
    obtain ⟨h1, h2⟩ := decode_sound _ _ t width c hy hn1
      (by simp [Slice.length, deref_val, hxsl]; exact htn) hr1
    rw [hxsv, hysv', hwl] at h2
    exact ⟨ht1, htn, by rw [h1, hwl], h2⟩

/-! ### Honest shares -/

theorem xsOf_getD (bytes : Slice U8) (n len j : Nat) (hj : j < n) :
    (gfList (xsOf bytes n len)).getD j 0 = toGF (X bytes len j) := by
  simp [gfList, xsOf, List.getD_eq_getElem?_getD, hj]

theorem ysOf_getD (bytes : Slice U8) (n len j i : Nat) (hj : j < n) (hi : i < len - 2) :
    (gfList (ysOf bytes n len)).getD (j * (len - 2) + i) 0 = toGF (B bytes len j (2 + i)) := by
  rw [gfList_getD_any, ysOf, gatherList_getD _ _ _ _ _ _ _ hj hi]

/-- The shares lie on the polynomials `f i` (one per byte position, each of
degree < t): byte `i` of share `j`'s data is `f i` at share `j`'s point. -/
def OnPolys (bytes : Slice U8) (n len t : Nat) (f : Nat → List GF8) : Prop :=
  (∀ i < len - 2, (f i).length ≤ t) ∧
    ∀ i < len - 2, ∀ j < n, horner (f i) (toGF (X bytes len j)) = toGF (B bytes len j (2 + i))

theorem honest_lagrange (bytes : Slice U8) (n len t : Nat) (f : Nat → List GF8)
    (hin : ShamirInput bytes n len) (ht : t ≤ n) (hon : OnPolys bytes n len t f)
    (i : Nat) (hi : i < len - 2) (z : GF8) :
    lagrange (colPts ((xsOf bytes n len).take t) (ysOf bytes n len) (len - 2) i) z = horner (f i) z := by
  have hnd : (gfList ((xsOf bytes n len).take t)).Nodup :=
    List.Nodup.sublist ((List.take_sublist _ _).map _) (xsOf_nodup bytes n len hin)
  apply lagrange_correct
  · rw [colPts_fst]; exact hnd
  · rw [colPts_length]; simp [xsOf_length]; have := hon.1 i hi; omega
  · intro p hp
    obtain ⟨j, hj, rfl⟩ := colPts_mem_inv _ _ _ _ p hp
    simp [xsOf_length] at hj
    rw [gfList_take_getD _ _ _ hj.1, xsOf_getD _ _ _ _ hj.2, ysOf_getD _ _ _ _ _ hj.2 hi]
    exact hon.2 i hi j hj.2

theorem ok_bind {α β : Type} (a : α) (g : α → Result β) : (ok a >>= g) = g a :=
  bind_tc_ok a g

theorem combine_shamir_thr (bytes : Slice U8) (n len : Usize) (thr : Option Usize) :
    keyshare_core.sharing.combine_shamir bytes n len thr =
      keyshare_core.sharing.combine_shamir bytes n len (some (thr.getD n)) := by
  cases thr <;> rfl

/-- **Honest shares are combined correctly.** If at least `t` well-formed
shares all lie on polynomials of degree < t, `combine_shamir` returns their
values at 0 and reports no bad shares. -/
theorem combine_shamir_complete (bytes : Slice U8) (n len : Usize) (thr : Option Usize)
    (f : Nat → List GF8) (hin : ShamirInput bytes n.val len.val)
    (ht1 : 1 ≤ (thr.getD n).val) (htn : (thr.getD n).val ≤ n.val)
    (hon : OnPolys bytes n.val len.val (thr.getD n).val f) :
    keyshare_core.sharing.combine_shamir bytes n len thr ⦃ r =>
      ∃ c, r = .Ok c ∧ c.bad_shares.val = [] ∧ c.secret.val.length = len.val - 2 ∧
        ∀ i < len.val - 2, toGF (c.secret.val.getD i 0#u8) = horner (f i) 0 ⦄ := by
  rw [combine_shamir_thr]
  generalize thr.getD n = t at ht1 htn hon
  unfold keyshare_core.sharing.combine_shamir
  have hb : n.val * len.val ≤ bytes.length := by rw [hin.size]
  step with points_spec bytes n len hin.two hb hin.distinct as ⟨r, xs, hr, hxs⟩
  subst hr
  simp only
  have ht0 : ¬ t = 0#usize := by scalar_tac
  have hnt : ¬ n < t := by scalar_tac
  simp only [ht0, hnt, ite_false]
  have h2l : 2 ≤ len.val := hin.two
  step as ⟨width, hwv, _⟩
  have hwl : width.val = len.val - 2 := by rw [hwv]
  step with sharing_gather_spec bytes n len 2#usize (by simp; exact hin.two) hb as ⟨ys, hysv⟩
  have hxsl : xs.val.length = n.val := by rw [hxs]; simp
  have hysl : ys.val.length = n.val * width.val := by
    rw [hysv, gatherList_length]; simp [hwv]
  have hxsv : (alloc.vec.Vec.deref xs).val = xsOf bytes n.val len.val := by rw [deref_val, hxs]; rfl
  have hysv' : (alloc.vec.Vec.deref ys).val = ysOf bytes n.val len.val := by
    rw [deref_val, hysv]; simp [ysOf]
  have hnd : (gfList (xsOf bytes n.val len.val)).Nodup := xsOf_nodup bytes n.val len.val hin
  have hndt : (gfList ((xsOf bytes n.val len.val).take t.val)).Nodup :=
    List.Nodup.sublist ((List.take_sublist _ _).map _) hnd
  have hy : (alloc.vec.Vec.deref xs).length * width.val ≤ (alloc.vec.Vec.deref ys).length := by
    simp only [Slice.length, deref_val, hxsl, hysl]; simp
  step with consistent_spec (alloc.vec.Vec.deref xs) (alloc.vec.Vec.deref ys) t
    width (by simp [Slice.length, deref_val, hxsl]; exact htn) (by rw [hxsv]; exact hndt) hy
    as ⟨b, hbv⟩
  rw [hxsv, hysv'] at hbv
  simp only [Slice.length, hxsv, xsOf_length] at hbv
  have hbt : b = true := by
    rw [hbv]
    intro j hj1 hj2 i hi
    rw [hwl] at hi ⊢
    rw [honest_lagrange bytes n.val len.val t.val f hin htn hon i hi, xsOf_getD _ _ _ _ hj2,
      ysOf_getD _ _ _ _ _ hj2 hi]
    exact hon.2 i hi j hj2
  simp only [hbt, ite_true]
  step with prefix_spec (alloc.vec.Vec.deref xs) t
    (by simp [Slice.length, deref_val, hxsl]; exact htn) as ⟨base, hbasev⟩
  rw [hxsv] at hbasev
  have hbl : (alloc.vec.Vec.deref base).length * width.val ≤ (alloc.vec.Vec.deref ys).length := by
    simp only [Slice.length, deref_val, hbasev, hysl, List.length_take, xsOf_length]
    exact Nat.mul_le_mul_right _ (by omega)
  step with recover_at_lagrange (alloc.vec.Vec.deref base) (alloc.vec.Vec.deref ys) width 0#u8 hbl
    (by rw [deref_val, hbasev]; exact hndt) as ⟨sec, hs1, hs2⟩
  simp only [lift, alloc.vec.Vec.deref_mut]
  step with sharing_wipe_spec
  refine ⟨_, rfl, by simp, by simpa [alloc.vec.Vec.length, hwl] using hs1, fun i hi => ?_⟩
  have := hs2 i (by omega)
  rw [deref_val, hbasev, hysv', toGF_zero, hwl] at this
  rw [this, honest_lagrange bytes n.val len.val t.val f hin htn hon i hi]

/-! ### `combine` -/

/-- `lens` gives `n ≥ 1` shares, all of length `len`. -/
structure LensInput (lens : Slice Usize) (n len : Nat) : Prop where
  count : lens.length = n
  pos : 1 ≤ n
  each : ∀ q < n, (lens.val.getD q 0#usize).val = len

theorem combine_lengths (bytes : Slice U8) (lens : Slice Usize) (n len : Nat) (hl : LensInput lens n len)
    (hb : bytes.length = n * len) :
    ∃ L : Usize, L.val = len ∧ keyshare_core.sharing.check_lengths bytes lens = ok (.Ok L) := by
  have hn : 0 < lens.length := by rw [hl.count]; exact hl.pos
  let L := lens.val.getD 0 0#usize
  have hL : L.val = len := hl.each 0 hl.pos
  obtain ⟨r, hr, rfl⟩ := spec_ok (check_lengths_spec bytes lens L hn
    (fun q hq => by rw [hL]; exact hl.each q (by rw [hl.count] at hq; exact hq))
    (by rw [hb, hl.count, hL]))
  exact ⟨L, hL, hr⟩

theorem index_zero (bytes : Slice U8) (len : Nat) (h : 0 < bytes.length) :
    Slice.index_usize bytes 0#usize = ok (B bytes len 0 0) := by
  have h' : 0 < bytes.val.length := by simpa [Slice.length] using h
  obtain ⟨a, ha, hav⟩ := spec_ok (Slice.index_usize_spec bytes 0#usize (by simpa using h))
  rw [ha, hav]; simp [B, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h']

/-- On well-formed threshold shares, `combine` is `combine_shamir`. -/
theorem combine_eq_shamir (bytes : Slice U8) (lens : Slice Usize) (thr : Option Usize)
    (n len : Nat) (hin : ShamirInput bytes n len) (hl : LensInput lens n len) :
    ∃ N L : Usize, N.val = n ∧ L.val = len ∧
      keyshare_core.sharing.combine bytes lens thr = keyshare_core.sharing.combine_shamir bytes N L thr := by
  obtain ⟨L, hL, hcl⟩ := combine_lengths bytes lens n len hl hin.size
  refine ⟨Slice.len lens, L, by simpa using hl.count, hL, ?_⟩
  unfold keyshare_core.sharing.combine
  have hn0 : ¬ Slice.len lens = 0#usize := by
    intro h
    have e : (Slice.len lens).val = n := by simpa using hl.count
    rw [h] at e; have := hl.pos; simp at e; omega
  simp only [hn0, ite_false, hcl, Aeneas.Std.bind_ok]
  have hb : (Slice.len lens).val * L.val ≤ bytes.length := by
    rw [hin.size]; simp [hL]; rw [show lens.val.length = n by simpa [Slice.length] using hl.count]
  obtain ⟨r, hr, rfl⟩ := spec_ok (check_headers_loop_spec bytes (Slice.len lens) L 0#usize (by simp) hb
    (fun q hq jj hjj => check_header_shamir bytes L jj (by rw [hL]; exact hin.two)
      (by rw [hjj]; exact le_trans (Nat.mul_le_mul_right _ (by omega)) hb)
      (by rw [hL]; exact hin.kind 0 (by have := hl.pos; omega))
      (by rw [hL, hjj]; exact hin.kind q (by simp at hq; rw [← hl.count]; simpa [Slice.length] using hq))
      (by rw [hL, hjj]; exact hin.point q (by simp at hq; rw [← hl.count]; simpa [Slice.length] using hq))))
  simp only [keyshare_core.sharing.check_headers, hr, Aeneas.Std.bind_ok]
  rw [index_zero bytes len (by rw [hin.size]; have := hl.pos; have := hin.two; nlinarith),
    Aeneas.Std.bind_ok, hin.kind 0 hl.pos]
  simp [keyshare_core.sharing.XOR]

/-! ### XOR -/

/-- The flat input holds `n` XOR shares of length `len ≥ 1`. -/
structure XorInput (bytes : Slice U8) (n len : Nat) : Prop where
  one : 1 ≤ len
  size : bytes.length = n * len
  kind : ∀ q < n, B bytes len q 0 = 0#u8

/-- **XOR combining.** On well-formed XOR shares (and a threshold, if any, of
at most the number of shares), `combine_xor` returns, for each byte position,
the sum (XOR) of that byte over all shares. -/
theorem combine_xor_spec (bytes : Slice U8) (n len : Usize) (thr : Option Usize)
    (hin : XorInput bytes n.val len.val) (ht : ∀ t, thr = some t → t.val ≤ n.val) :
    keyshare_core.sharing.combine_xor bytes n len thr ⦃ r =>
      ∃ c, r = .Ok c ∧ c.bad_shares.val = [] ∧ c.secret.val.length = len.val - 1 ∧
        ∀ k < len.val - 1, toGF (c.secret.val.getD k 0#u8) =
          ((List.range n.val).map (fun q => toGF (B bytes len.val q (1 + k)))).sum ⦄ := by
  have hb : n.val * len.val ≤ bytes.length := by rw [hin.size]
  have h1l : 1 ≤ len.val := hin.one
  have main : (do
      let width ← len - 1#usize
      let ys ← keyshare_core.sharing.gather bytes n len 1#usize
      let secret ← keyshare_core.xor.combine (alloc.vec.Vec.deref ys) width
      let (s1, _) ← lift (alloc.vec.Vec.deref_mut ys)
      let _ ← keyshare_core.sharing.wipe s1
      ok (core.result.Result.Ok { secret, bad_shares := (alloc.vec.Vec.new U8) } :
        core.result.Result keyshare_core.sharing.Combined keyshare_core.sharing.Error)) ⦃ r =>
      ∃ c, r = .Ok c ∧ c.bad_shares.val = [] ∧ c.secret.val.length = len.val - 1 ∧
        ∀ k < len.val - 1, toGF (c.secret.val.getD k 0#u8) =
          ((List.range n.val).map (fun q => toGF (B bytes len.val q (1 + k)))).sum ⦄ := by
    step as ⟨width, hwv, _⟩
    have hwl : width.val = len.val - 1 := by rw [hwv]
    step with sharing_gather_spec bytes n len 1#usize (by simp; omega) hb as ⟨ys, hysv⟩
    step with combine_spec (alloc.vec.Vec.deref ys) width as ⟨sec, hs1, hs2⟩
    simp only [lift, alloc.vec.Vec.deref_mut]
    step with sharing_wipe_spec
    refine ⟨_, rfl, by simp, by simpa [alloc.vec.Vec.length, hwl] using hs1, fun k hk => ?_⟩
    rw [hs2 k (by omega)]
    have hyl : (alloc.vec.Vec.deref ys).length = n.val * width.val := by
      simp only [Slice.length, deref_val, hysv, gatherList_length]; simp [hwl]
    rw [hyl, Nat.mul_div_cancel _ (by omega), colSum_eq_sum _ _ _ _ 0 (Nat.zero_le _), Nat.sub_zero,
      ← List.range_eq_range']
    congr 1
    apply List.map_congr_left
    intro q hq
    rw [deref_val, hysv, gfList_getD_any]
    simp only [List.mem_range] at hq
    rw [hwl, gatherList_getD _ _ _ _ _ _ _ hq (by omega)]
  unfold keyshare_core.sharing.combine_xor
  cases thr with
  | none => exact main
  | some t =>
    have htn : ¬ n < t := by have := ht t rfl; scalar_tac
    simp only [htn, ite_false]
    exact main

/-- On well-formed XOR shares, `combine` is `combine_xor`. -/
theorem combine_eq_xor (bytes : Slice U8) (lens : Slice Usize) (thr : Option Usize)
    (n len : Nat) (hin : XorInput bytes n len) (hl : LensInput lens n len) :
    ∃ N L : Usize, N.val = n ∧ L.val = len ∧
      keyshare_core.sharing.combine bytes lens thr = keyshare_core.sharing.combine_xor bytes N L thr := by
  obtain ⟨L, hL, hcl⟩ := combine_lengths bytes lens n len hl hin.size
  refine ⟨Slice.len lens, L, by simpa using hl.count, hL, ?_⟩
  unfold keyshare_core.sharing.combine
  have hn0 : ¬ Slice.len lens = 0#usize := by
    intro h
    have e : (Slice.len lens).val = n := by simpa using hl.count
    rw [h] at e; have := hl.pos; simp at e; omega
  simp only [hn0, ite_false, hcl, Aeneas.Std.bind_ok]
  have hb : (Slice.len lens).val * L.val ≤ bytes.length := by
    rw [hin.size]; simp [hL]; rw [show lens.val.length = n by simpa [Slice.length] using hl.count]
  obtain ⟨r, hr, rfl⟩ := spec_ok (check_headers_loop_spec bytes (Slice.len lens) L 0#usize (by simp) hb
    (fun q hq jj hjj => check_header_xor bytes L jj (by rw [hL]; exact hin.one)
      (by rw [hjj]; exact le_trans (Nat.mul_le_mul_right _ (by omega)) hb)
      (by rw [hL]; exact hin.kind 0 (by have := hl.pos; omega))
      (by rw [hL, hjj]; exact hin.kind q (by simp at hq; rw [← hl.count]; simpa [Slice.length] using hq))))
  simp only [keyshare_core.sharing.check_headers, hr, Aeneas.Std.bind_ok]
  rw [index_zero bytes len (by rw [hin.size]; have := hl.pos; have := hin.one; nlinarith),
    Aeneas.Std.bind_ok, hin.kind 0 hl.pos]
  simp [keyshare_core.sharing.XOR]

end KeyshareCode
