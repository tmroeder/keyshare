/-
Specs of the collector, `offer`, `offer_all` and the whole-file `encode` of
the text format.
-/
import CodeProofs.TextLine

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

theorem T_LINE_BYTES_val : keyshare_core.text.LINE_BYTES.val = 20 := by
  simp [keyshare_core.text.LINE_BYTES]

/-! ### The collector -/

theorem coll_inner_spec (lines : alloc.vec.Vec U8) (c : Usize) (hc : c.val ≤ 20)
    (hb : lines.val.length + (20 - c.val) ≤ Usize.max) :
    keyshare_core.text.collector_loop0_loop0 lines c ⦃ r =>
      r.val = lines.val ++ List.replicate (20 - c.val) 0#u8 ⦄ := by
  unfold keyshare_core.text.collector_loop0_loop0
  have h20 := T_LINE_BYTES_val
  if h : c < keyshare_core.text.LINE_BYTES then
    simp only [h, ite_true]
    have : c.val < 20 := by scalar_tac
    have : lines.val.length < Usize.max := by omega
    step as ⟨l1, hl1⟩
    step as ⟨c1, hc1⟩
    step with coll_inner_spec l1 c1 (by omega) (by simp [hl1]; omega) as ⟨r, hr⟩
    rw [hr, hl1, hc1, List.append_assoc]
    congr 1
    rw [show 20 - c.val = (20 - (c.val + 1)) + 1 by omega, List.replicate_succ]
    rfl
  else
    simp only [h, ite_false, WP.spec_ok]
    have : c.val = 20 := by scalar_tac
    simp [this]
termination_by 20 - c.val
decreasing_by all_goals scalar_tac

theorem coll_outer_spec (total : Usize) (lines : alloc.vec.Vec U8) (present unav : alloc.vec.Vec Bool)
    (i : Usize) (hi : i.val ≤ total.val) (hb : total.val * 20 ≤ Usize.max)
    (hl : lines.val = List.replicate (i.val * 20) 0#u8) (hp : present.val = List.replicate i.val false)
    (hu : unav.val = List.replicate i.val false) :
    keyshare_core.text.collector_loop0 total lines present unav i ⦃ r =>
      r.1.val = List.replicate (total.val * 20) 0#u8 ∧ r.2.1.val = List.replicate total.val false ∧
      r.2.2.val = List.replicate total.val false ⦄ := by
  unfold keyshare_core.text.collector_loop0
  if h : i < total then
    simp only [h, ite_true]
    have hit : i.val < total.val := by scalar_tac
    step with coll_inner_spec lines 0#usize (by simp) (by rw [hl]; simp; nlinarith) as ⟨l1, hl1⟩
    step as ⟨p1, hp1⟩
    step as ⟨u1, hu1⟩
    step as ⟨i1, hi1⟩
    step with coll_outer_spec total l1 p1 u1 i1 (by omega) hb
      (by rw [hl1, hl, hi1]; simp [Nat.add_mul, List.replicate_add])
      (by rw [hp1, hp, hi1, List.replicate_succ']) (by rw [hu1, hu, hi1, List.replicate_succ'])
      as ⟨r, hr1, hr2, hr3⟩
    exact ⟨hr1, hr2, hr3⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = total.val := by scalar_tac
    rw [← this]; exact ⟨hl, hp, hu⟩
termination_by total.val - i.val
decreasing_by all_goals scalar_tac

/-- The number of lines of a header's layout. -/
abbrev hT (h : keyshare_core.text.Header) : Nat := KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val

theorem collector_spec (h : keyshare_core.text.Header) (hk : 0 < h.k.val) (hp : h.p.val ≤ 255)
    (hsz : 256 * (h.bytes.val + 20) ≤ Usize.max) :
    keyshare_core.text.collector h ⦃ c => c.header = h ∧
      c.lines.val = List.replicate (hT h * 20) 0#u8 ∧ c.present.val = List.replicate (hT h) false ∧
      c.unavailable.val = List.replicate (hT h) false ⦄ := by
  unfold keyshare_core.text.collector
  step with total_lines_spec h.bytes h.k h.p hsz hk hp as ⟨tot, htot⟩
  have hb := total_lines_bound h.bytes.val h.k.val h.p.val hk hp
  step with coll_outer_spec tot (alloc.vec.Vec.new U8) (alloc.vec.Vec.new Bool) (alloc.vec.Vec.new Bool)
    0#usize (by simp) (by rw [htot]; omega) (by simp) (by simp) (by simp) as ⟨l, pr, un, hl, hp, hu⟩
  rw [htot] at hl hp hu
  exact ⟨hl, hp, hu⟩

/-! ### Storing a line -/

/-- `L` with line `i` (bytes `20 i .. 20 i + 20`) replaced by `line`. -/
def setLine (L : List U8) (i : Nat) (line : List U8) : List U8 :=
  (List.range L.length).map (fun q => if i * 20 ≤ q ∧ q < i * 20 + 20 then line.getD (q - i * 20) 0#u8 else L.getD q 0#u8)

theorem setLine_length (L : List U8) (i : Nat) (line : List U8) : (setLine L i line).length = L.length := by
  simp [setLine]

theorem setLine_getD (L : List U8) (i : Nat) (line : List U8) (q : Nat) (hq : q < L.length) :
    (setLine L i line).getD q 0#u8 =
      if i * 20 ≤ q ∧ q < i * 20 + 20 then line.getD (q - i * 20) 0#u8 else L.getD q 0#u8 := by
  simp [setLine, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hq]

theorem store_loop_spec (c : keyshare_core.text.Collector) (i : Usize) (line : Slice U8) (j : Usize)
    (L : List U8) (hj : j.val ≤ 20) (hline : line.val.length = 20) (hi : i.val * 20 + 20 ≤ L.length)
    (hlen : c.lines.val.length = L.length)
    (hc : ∀ q < L.length, c.lines.val.getD q 0#u8 =
      if i.val * 20 ≤ q ∧ q < i.val * 20 + j.val then line.val.getD (q - i.val * 20) 0#u8 else L.getD q 0#u8) :
    keyshare_core.text.store_loop c i line j ⦃ r =>
      r.header = c.header ∧ r.present = c.present ∧ r.unavailable = c.unavailable ∧
      r.lines.val = setLine L i.val line.val ⦄ := by
  unfold keyshare_core.text.store_loop
  have h20 := T_LINE_BYTES_val
  have hmax : L.length ≤ Usize.max := by rw [← hlen]; scalar_tac
  if h : j < keyshare_core.text.LINE_BYTES then
    simp only [h, ite_true]
    have hj20 : j.val < 20 := by scalar_tac
    step as ⟨b, hb⟩
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    rw [h20] at hi2
    step as ⟨x, back, hx, hback⟩
    step as ⟨j1, hj1⟩
    step with store_loop_spec { c with lines := back b } i line j1 L (by omega) hline hi
      (by rw [hback]; simp [hlen]) (by
        intro q hq
        have hcq := hc q hq
        simp only [List.getD_eq_getElem?_getD] at hcq
        simp only [hback, alloc.vec.Vec.set_val_eq, List.getD_eq_getElem?_getD, List.getElem?_set]
        have hql : q < c.lines.val.length := by omega
        by_cases hqe : i3.val = q
        · simp only [hqe, hql, ite_true, Option.getD_some]
          have : q - i.val * 20 = j.val := by omega
          rw [if_pos (by omega), this, hb, List.getElem?_eq_getElem (by omega)]; rfl
        · simp only [hqe, ite_false]
          rw [hcq]
          split <;> split <;> first | rfl | omega) as ⟨r, hr1, hr2, hr3, hr4⟩
    exact ⟨hr1, hr2, hr3, hr4⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have hj : j.val = 20 := by scalar_tac
    refine ⟨by trivial, by trivial, by trivial, ?_⟩
    apply List.ext_getElem
    · simp [setLine, hlen]
    intro q h1 h2
    have := hc q (by omega)
    rw [hj] at this
    rw [List.getD_eq_getElem _ _ h1] at this
    rw [this, ← List.getD_eq_getElem _ 0#u8 h2, setLine_getD _ _ _ _ (by omega)]
termination_by 20 - j.val
decreasing_by all_goals scalar_tac

theorem store_spec (c : keyshare_core.text.Collector) (i : Usize) (line : Slice U8)
    (hline : line.val.length = 20) (hi : i.val * 20 + 20 ≤ c.lines.val.length)
    (hp : i.val < c.present.val.length) :
    keyshare_core.text.store c i line ⦃ r =>
      r.header = c.header ∧ r.unavailable = c.unavailable ∧
      r.lines.val = setLine c.lines.val i.val line.val ∧ r.present.val = c.present.val.set i.val true ⦄ := by
  unfold keyshare_core.text.store
  step with store_loop_spec c i line 0#usize c.lines.val (by simp) hline hi rfl (by
    intro q hq; simp) as ⟨c1, h1, h2, h3, h4⟩
  step as ⟨x, back, hx, hback⟩
  refine ⟨h1, h3, h4, ?_⟩
  rw [hback]; simp [h2]

/-! ### Offering a rendered line -/

/-! ### Reading a line out of the input -/

theorem get_line_loop_spec (sl : Slice U8) (start len : Usize) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ len.val) (hb : start.val + len.val ≤ sl.val.length)
    (hv : v.val = (sl.val.drop start.val).take i.val) :
    keyshare_core.text.get_line_loop sl start len v i ⦃ r => r.val = (sl.val.drop start.val).take len.val ⦄ := by
  unfold keyshare_core.text.get_line_loop
  if h : i < len then
    simp only [h, ite_true]
    have hil : i.val < len.val := by scalar_tac
    have hbl : sl.val.length ≤ Usize.max := by scalar_tac
    step as ⟨j, hj⟩
    step as ⟨a, ha⟩
    have : v.val.length < Usize.max := by rw [hv]; simp; omega
    step as ⟨v1, hv1⟩
    step as ⟨i3, hi3⟩
    step with get_line_loop_spec sl start len v1 i3 (by omega) hb (by
      rw [hv1, hv, hi3, List.take_add_one]
      congr 1
      rw [List.getElem?_drop, List.getElem?_eq_getElem (by omega)]
      simp [ha, hj]) as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = len.val := by scalar_tac
    rw [hv, this]
termination_by len.val - i.val
decreasing_by all_goals scalar_tac

theorem get_line_spec (sl : Slice U8) (start len : Usize) (hb : start.val + len.val ≤ sl.val.length) :
    keyshare_core.text.get_line sl start len ⦃ r => r.val = (sl.val.drop start.val).take len.val ⦄ :=
  get_line_loop_spec sl start len _ 0#usize (by simp) hb (by simp)

/-! ### Header lines -/

/-- `"KEYSHARE-3"`. -/
abbrev KS : List U8 := [75#u8, 69#u8, 89#u8, 83#u8, 72#u8, 65#u8, 82#u8, 69#u8, 45#u8, 51#u8]

theorem KS_low : ∀ x ∈ KS, x.val < 97 := by simp

theorem up_low (c : U8) (h : c.val < 97) : up c = c := by
  unfold up; rw [if_neg (by omega)]

theorem ihl_loop_true (line : Slice U8) (i : Usize) (hi : i.val ≤ 10) (hpre : line.val.take 10 = KS) :
    keyshare_core.text.is_header_line_loop line
      (Array.make 10#usize [75#u8, 69#u8, 89#u8, 83#u8, 72#u8, 65#u8, 82#u8, 69#u8, 45#u8, 51#u8]) i ⦃ r => r = true ⦄ := by
  unfold keyshare_core.text.is_header_line_loop
  have hl : 10 ≤ line.val.length := by
    have := congrArg List.length hpre; simp [KS] at this; omega
  step as ⟨s, hs⟩
  have hsl : Slice.len s = 10#usize := by
    apply UScalar.eq_of_val_eq; simp [hs, Array.val_to_slice, Array.make_val, KS]
  rw [hsl]
  if h : i < 10#usize then
    simp only [h, ite_true]
    have hi10 : i.val < 10 := by scalar_tac
    step as ⟨c, hc⟩
    have hcK : c = KS[i.val]'(by simp [KS]; omega) := by
      rw [hc]
      have : line.val[i.val] = (line.val.take 10)[i.val]'(by simp; omega) := by simp
      rw [this]; simp only [hpre]
    have hcl : c.val < 97 := by
      rw [hcK]; exact KS_low _ (List.getElem_mem _)
    step with upper_spec as ⟨u, hu⟩
    rw [hu, up_low c hcl]
    step as ⟨m, hm⟩
    have : m = c := by rw [hm, hcK]; simp [Array.make_val]
    rw [this]
    simp only [bne_self_eq_false, Bool.false_eq_true, ite_false]
    step as ⟨i5, hi5⟩
    step with ihl_loop_true line i5 (by omega) hpre as ⟨r, hr⟩
    exact hr
  else
    simp [h]
termination_by 10 - i.val
decreasing_by all_goals scalar_tac

theorem is_header_line_true (line : Slice U8) (hpre : line.val.take 10 = KS) :
    keyshare_core.text.is_header_line line ⦃ r => r = true ⦄ := by
  unfold keyshare_core.text.is_header_line
  have hl : 10 ≤ line.val.length := by
    have := congrArg List.length hpre; simp [KS] at this; omega
  step as ⟨s, hs⟩
  have : ¬ Slice.len line < Slice.len s := by
    simp [hs, Array.val_to_slice, Array.make_val]; omega
  simp only [this, ite_false]
  exact ihl_loop_true line 0#usize (by simp) hpre

theorem is_header_line_false (line : Slice U8)
    (h : ∀ c, line.val.head? = some c → c.val < 97 ∧ c ≠ 75#u8) :
    keyshare_core.text.is_header_line line ⦃ r => r = false ⦄ := by
  unfold keyshare_core.text.is_header_line
  step as ⟨s, hs⟩
  if hlt : Slice.len line < Slice.len s then
    simp [hlt]
  else
    simp only [hlt, ite_false]
    have hl : 10 ≤ line.val.length := by
      simp [hs, Array.val_to_slice, Array.make_val] at hlt; omega
    obtain ⟨c0, t, ht⟩ := List.exists_cons_of_ne_nil (List.ne_nil_of_length_pos (show 0 < line.val.length by omega))
    have hc0 : line.val.head? = some c0 := by rw [ht]; rfl
    obtain ⟨hlow, hne⟩ := h c0 hc0
    unfold keyshare_core.text.is_header_line_loop
    step as ⟨s2, hs2⟩
    have : (0#usize) < Slice.len s2 := by simp [hs2, Array.val_to_slice, Array.make_val]
    simp only [this, ite_true]
    step as ⟨c, hc⟩
    have hcc : c = c0 := by
      rw [hc]; simp [ht]
    step with upper_spec as ⟨u, hu⟩
    rw [hu, up_low c (by rw [hcc]; exact hlow)]
    step as ⟨m, hm⟩
    have hm' : m = 75#u8 := by rw [hm]; simp [Array.make_val]
    rw [hm', hcc]
    have : (c0 != 75#u8) = true := by simpa using hne
    simp [this]

theorem lineL_head (total index : Nat) (line : List U8) (c : Nat) (sp : List U8) :
    ∀ x, (lineL total index line c sp).head? = some x → x.val < 97 ∧ x ≠ 75#u8 := by
  intro x hx
  unfold lineL at hx
  have hd := decL_digits (index + 1)
  have hne := decL_ne_nil (index + 1)
  by_cases hp : (decL total).length - (decL (index + 1)).length = 0
  · rw [hp] at hx
    simp only [List.replicate_zero, List.nil_append, List.append_assoc] at hx
    obtain ⟨a, t, ht⟩ := List.exists_cons_of_ne_nil hne
    rw [ht] at hx hd
    simp at hx
    subst hx
    have := hd a (by simp)
    refine ⟨by omega, fun h => by rw [h] at this; simp at this⟩
  · obtain ⟨m, hm⟩ : ∃ m, (decL total).length - (decL (index + 1)).length = m + 1 := ⟨_, (Nat.succ_pred_eq_of_ne_zero hp).symm⟩
    rw [hm, List.replicate_succ] at hx
    simp at hx
    subst hx
    refine ⟨by decide, by decide⟩

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

theorem vec_deref_eq (v : alloc.vec.Vec U8) (s : Slice U8) (h : v.val = s.val) :
    alloc.vec.Vec.deref v = s := by
  apply Slice.ext; rw [deref_val_any]; exact h

/-- With the printed number of line `i`, a candidate whose check matches line
`i` is placed as line `i`, whatever `index` is. -/
theorem pick_num_spec (h : keyshare_core.text.Header) (total index n i : Usize) (line : Slice U8)
    (check : U32) (hn : n.val = i.val + 1) (hi : i.val < total.val)
    (hc : keyshare_core.text.line_check inst hash h i line = ok check) :
    keyshare_core.text.pick inst hash h total index (some n) line check ⦃ r => r = some i ⦄ := by
  unfold keyshare_core.text.pick
  simp only
  have h1 : n ≥ 1#usize := by scalar_tac
  have h2 : n ≤ total := by scalar_tac
  have h3 : i < total := by scalar_tac
  simp only [h1, h2, ite_true]
  step as ⟨i1, hi1⟩
  have hi1e : i1 = i := UScalar.eq_of_val_eq (by omega)
  subst hi1e
  by_cases hne : i1 = index
  · rw [← hne]
    rw [if_neg (by intro h; simp only [bne_iff_ne, ne_eq, not_true_eq_false] at h), if_pos h3, hc,
      Aeneas.Std.bind_ok, if_pos rfl]
    simp
  · rw [if_pos (by simpa using hne), hc, Aeneas.Std.bind_ok, if_pos rfl]
    simp

/-- A candidate for line `i`, with its printed number, is stored as line `i`. -/
theorem try_line_spec (c : keyshare_core.text.Collector) (index n i : Usize) (l : alloc.vec.Vec U8)
    (w : U32) (hn : n.val = i.val + 1) (hi : i.val < c.present.val.length)
    (hlines : c.lines.val.length = c.present.val.length * 20) (hl : l.val.length = 20)
    (hc : keyshare_core.text.line_check inst hash c.header i (alloc.vec.Vec.deref l) = ok w) :
    keyshare_core.text.try_line inst hash c index (some n) (some (l, w)) ⦃ r =>
      r.1 = some i ∧ r.2.header = c.header ∧ r.2.unavailable = c.unavailable ∧
      r.2.lines.val = setLine c.lines.val i.val l.val ∧ r.2.present.val = c.present.val.set i.val true ⦄ := by
  unfold keyshare_core.text.try_line
  simp only
  step with pick_num_spec inst hash c.header (alloc.vec.Vec.len c.present) index n i
    (alloc.vec.Vec.deref l) w hn (by simp; omega) hc as ⟨o, ho⟩
  subst ho
  simp only
  step with store_spec c i (alloc.vec.Vec.deref l) (by rw [deref_val_any]; exact hl) (by omega) hi
    as ⟨c1, a1, a2, a3, a4⟩
  rw [deref_val_any] at a3
  first | exact ⟨rfl, a1, a2, a3, a4⟩ | exact ⟨a1, a2, a3, a4⟩

/-- **Offering rendered line `i`** stores it as line `i`, whatever `index` is:
its first 38 characters, read directly, have the right check. -/
theorem offer_spec (c : keyshare_core.text.Collector) (index : Usize) (input : Slice U8)
    (i : Usize) (line : Slice U8) (cc : U32) (sp : List U8)
    (hi : i.val < c.present.val.length) (hlines : c.lines.val.length = c.present.val.length * 20)
    (hline : line.val.length = 20)
    (hcc : keyshare_core.text.line_check inst hash c.header i line = ok cc) (hccb : cc.val < 2 ^ 30)
    (hsp : sp.length = 24) (hspc : AllChr sp)
    (hin : input.val = lineL (hT c.header) i.val line.val cc.val sp)
    (hidx : i.val + 1 < 10 ^ 12) (hmax : i.val + 1 + 9 ≤ Usize.max)
    (hsz : 2 * input.val.length + 2 ≤ Usize.max) :
    keyshare_core.text.offer inst hash c index input ⦃ r =>
      r.2.header = c.header ∧ r.2.unavailable = c.unavailable ∧
      r.2.lines.val = setLine c.lines.val i.val line.val ∧ r.2.present.val = c.present.val.set i.val true ⦄ := by
  unfold keyshare_core.text.offer
  step with readings_lineL input (hT c.header) i.val line.val cc.val sp hline hsp hspc hidx hmax hin hsz
    as ⟨r, w, hw, hwv, ch, hch, hchv⟩
  rw [hch]
  simp only
  step with direct_line_spec (alloc.vec.Vec.deref ch) line.val cc.val sp hline hccb
    (by rw [deref_val_any, hchv]) as ⟨o, l, wv, ho, hl, hwv'⟩
  subst ho
  have hwe : wv = cc := UScalar.eq_of_val_eq hwv'
  subst hwe
  have hld : alloc.vec.Vec.deref l = line := vec_deref_eq _ _ hl
  rw [hw]
  step with try_line_spec inst hash c index w i l wv hwv hi hlines (by rw [hl]; exact hline)
    (by rw [hld]; exact hcc) as ⟨o1, c1, ho1, a1, a2, a3, a4⟩
  subst ho1
  simp only [WP.spec_ok]
  rw [hl] at a3
  exact ⟨a1, a2, a3, a4⟩

end

/-! ### Offering all the lines -/

theorem lineAt_length (L : List U8) (i : Nat) : (KeyshareSpec.lineAt L i).length = 20 := by
  simp [KeyshareSpec.lineAt]

theorem setLine_getD' (L : List U8) (i : Nat) (line : List U8) (q : Nat) :
    (setLine L i line).getD q 0#u8 =
      if q < L.length ∧ i * 20 ≤ q ∧ q < i * 20 + 20 then line.getD (q - i * 20) 0#u8 else L.getD q 0#u8 := by
  by_cases hq : q < L.length
  · rw [setLine_getD _ _ _ _ hq]; simp [hq]
  · simp only [hq, false_and, ite_false]
    rw [List.getD_eq_default _ _ (by rw [setLine_length]; omega), List.getD_eq_default _ _ (by omega)]

theorem lineAt_setLine_same (L : List U8) (i : Nat) (line : List U8) (hi : i * 20 + 20 ≤ L.length)
    (hl : line.length = 20) : KeyshareSpec.lineAt (setLine L i line) i = line := by
  apply List.ext_getElem
  · simp [KeyshareSpec.lineAt, hl]
  intro c h1 h2
  have hc : c < 20 := by simpa [KeyshareSpec.lineAt] using h1
  simp only [KeyshareSpec.lineAt, List.getElem_map, List.getElem_range]
  rw [setLine_getD', if_pos (by omega), show i * 20 + c - i * 20 = c by omega,
    List.getD_eq_getElem _ _ (by omega)]

theorem lineAt_setLine_other (L : List U8) (i j : Nat) (line : List U8) (hij : j ≠ i) :
    KeyshareSpec.lineAt (setLine L i line) j = KeyshareSpec.lineAt L j := by
  unfold KeyshareSpec.lineAt
  apply List.map_congr_left
  intro c hc
  have : c < 20 := by simpa using hc
  rw [setLine_getD', if_neg]
  intro ⟨_, h1, h2⟩
  rcases Nat.lt_or_gt_of_ne hij with h | h
  · have : j * 20 + 20 ≤ i * 20 := by nlinarith
    omega
  · have : i * 20 + 20 ≤ j * 20 := by nlinarith
    omega

/-- Rendered lines are distinct for distinct line numbers. -/
theorem lineL_inj (T i i' : Nat) (l l' : List U8) (c c' : Nat) (sp sp' : List U8)
    (hl : l.length = 20) (hl' : l'.length = 20) (hs : sp.length = 24) (hs' : sp'.length = 24)
    (hc : AllChr sp) (hc' : AllChr sp')
    (h : lineL T i l c sp = lineL T i' l' c' sp') : i = i' := by
  have e := congrArg wordsM h
  rw [wordsM_lineL _ _ _ _ _ hl hs hc, wordsM_lineL _ _ _ _ _ hl' hs' hc'] at e
  simp only [Prod.mk.injEq] at e
  obtain ⟨e1, e2⟩ := e
  have hlen : (decL (i + 1)).length = (decL (i' + 1)).length := by
    have := congrArg List.head? e2; simpa using this
  have e3 := congrArg (List.take (decL (i + 1)).length) e1
  simp only [List.append_assoc, List.take_left' rfl] at e3
  rw [hlen, List.take_left' rfl] at e3
  have := congrArg valL e3
  rw [valL_decL, valL_decL] at this
  omega

theorem lineL_head2 (total index : Nat) (line : List U8) (c : Nat) (sp : List U8) :
    ∀ x, (lineL total index line c sp).head? = some x → x = 32#u8 ∨ (48 ≤ x.val ∧ x.val ≤ 57) := by
  intro x hx
  unfold lineL at hx
  have hd := decL_digits (index + 1)
  have hne := decL_ne_nil (index + 1)
  by_cases hp : (decL total).length - (decL (index + 1)).length = 0
  · rw [hp] at hx
    simp only [List.replicate_zero, List.nil_append, List.append_assoc] at hx
    obtain ⟨a, t, ht⟩ := List.exists_cons_of_ne_nil hne
    rw [ht] at hx hd
    simp at hx
    subst hx
    exact Or.inr (hd a (by simp))
  · obtain ⟨m, hm⟩ : ∃ m, (decL total).length - (decL (index + 1)).length = m + 1 :=
      ⟨_, (Nat.succ_pred_eq_of_ne_zero hp).symm⟩
    rw [hm, List.replicate_succ] at hx
    simp at hx
    exact Or.inl hx.symm

theorem lineL_ne_nil (total index : Nat) (line : List U8) (c : Nat) (sp : List U8) :
    lineL total index line c sp ≠ [] := by
  unfold lineL; simp [decL_ne_nil]

theorem flatten_slice (ls : List (List U8)) (j : Nat) (hj : j < ls.length) :
    ((ls.flatten.drop (ls.take j).flatten.length).take (ls[j]).length) = ls[j] := by
  induction ls generalizing j with
  | nil => simp at hj
  | cons a t ih =>
    cases j with
    | zero => simp
    | succ j =>
      have := ih j (by simpa using hj)
      simp only [List.take_succ_cons, List.flatten_cons, List.length_append, List.getElem_cons_succ]
      rw [← List.drop_drop, List.drop_left' rfl]
      exact this

theorem flatten_take_succ (ls : List (List U8)) (j : Nat) (hj : j < ls.length) :
    (ls.take (j + 1)).flatten.length = (ls.take j).flatten.length + (ls[j]).length := by
  rw [List.take_add_one, List.getElem?_eq_getElem hj, Option.toList_some, List.flatten_append,
    List.length_append]
  simp

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

/-- `l` is the rendering of line `i` of the encoded lines `E`, under header `h`. -/
def Rendered (h : keyshare_core.text.Header) (E : List U8) (i : Nat) (l : List U8) : Prop :=
  ∃ (iu : Usize) (cc : U32) (sp : List U8), iu.val = i ∧ cc.val < 2 ^ 30 ∧
    (∀ s : Slice U8, s.val = KeyshareSpec.lineAt E i → keyshare_core.text.line_check inst hash h iu s = ok cc) ∧
    sp.length = 24 ∧ AllChr sp ∧
    l = lineL (hT h) i (KeyshareSpec.lineAt E i) cc.val sp

/-- The lines a reader may see: empty lines, comments, header lines, and
rendered numbered lines. -/
def Allowed (h : keyshare_core.text.Header) (E : List U8) (l : List U8) : Prop :=
  l = [] ∨ l.head? = some 35#u8 ∨ l.take 10 = KS ∨ ∃ i < hT h, Rendered inst hash h E i l

/-- The collector's state: header `h`, the right sizes, and every line marked
present holds the encoded line. -/
def Inv (h : keyshare_core.text.Header) (E : List U8) (c : keyshare_core.text.Collector) : Prop :=
  c.header = h ∧ c.present.val.length = hT h ∧ c.lines.val.length = hT h * 20 ∧
    ∀ i < hT h, c.present.val.getD i false = true → KeyshareSpec.lineAt c.lines.val i = KeyshareSpec.lineAt E i

/-- A new collector satisfies the invariant. -/
theorem collector_inv (h : keyshare_core.text.Header) (E : List U8) (c : keyshare_core.text.Collector)
    (hc : c.header = h ∧ c.lines.val = List.replicate (hT h * 20) 0#u8 ∧
      c.present.val = List.replicate (hT h) false ∧ c.unavailable.val = List.replicate (hT h) false) :
    Inv h E c := by
  obtain ⟨h1, h2, h3, _⟩ := hc
  refine ⟨h1, by simp [h3], by simp [h2], ?_⟩
  intro i hi hp
  rw [h3, List.getD_eq_getElem _ _ (by simpa using hi)] at hp
  simp at hp

theorem rendered_inj (h : keyshare_core.text.Header) (E : List U8) (i i' : Nat) (l : List U8)
    (h1 : Rendered inst hash h E i l) (h2 : Rendered inst hash h E i' l) : i = i' := by
  obtain ⟨_, _, _, _, _, _, hs1, hc1, e1⟩ := h1
  obtain ⟨_, _, _, _, _, _, hs2, hc2, e2⟩ := h2
  exact lineL_inj _ _ _ _ _ _ _ _ _ (lineAt_length _ _) (lineAt_length _ _) hs1 hs2 hc1 hc2 (e1.symm.trans e2)

/-- One line of `offer_all`. -/
theorem offer_one_spec (h : keyshare_core.text.Header) (E : List U8) (c : keyshare_core.text.Collector)
    (pos len : Usize) (line : alloc.vec.Vec U8) (hT1 : hT h < 10 ^ 11)
    (hlv : line.val.length = len.val) (hall : Allowed inst hash h E line.val)
    (hsz : 2 * line.val.length + 2 ≤ Usize.max) (hpm : pos.val < Usize.max) (hinv : Inv h E c) :
    (if len = 0#usize
      then ok (c, pos)
      else
        do
        let i2 ← alloc.vec.Vec.index_usize line 0#usize
        if i2 = 35#u8
        then ok (c, pos)
        else
          let s := alloc.vec.Vec.deref line
          let b ← keyshare_core.text.is_header_line s
          if b
          then ok (c, pos)
          else
            let s1 := alloc.vec.Vec.deref line
            let (_, c2) ← keyshare_core.text.offer inst hash c pos s1
            let pos2 ← pos + 1#usize
            ok (c2, pos2)) ⦃ r =>
      Inv h E r.1 ∧ r.2.val ≤ pos.val + 1 ∧
      (∀ i < hT h, c.present.val.getD i false = true → r.1.present.val.getD i false = true) ∧
      (∀ i < hT h, Rendered inst hash h E i line.val → r.1.present.val.getD i false = true) ⦄ := by
  have hinv0 := hinv
  obtain ⟨hh, hpl, hll, hlines⟩ := hinv
  have hcmax : c.lines.val.length ≤ Usize.max := by scalar_tac
  have skip : (ok (c, pos) : Result (keyshare_core.text.Collector × Usize)) ⦃ r =>
      Inv h E r.1 ∧ r.2.val ≤ pos.val + 1 ∧
      (∀ i < hT h, c.present.val.getD i false = true → r.1.present.val.getD i false = true) ∧
      (∀ i < hT h, Rendered inst hash h E i line.val → r.1.present.val.getD i false = true) ⦄ →
      True := fun _ => trivial
  clear skip
  by_cases hr : ∃ i < hT h, Rendered inst hash h E i line.val
  · obtain ⟨i, hi, hR⟩ := hr
    have hR0 := hR
    obtain ⟨iu, cc, sp, hiu, hccb, hchk, hsp, hspc, hlineq⟩ := hR
    have hne : ¬ len = 0#usize := by
      intro h0
      have : line.val.length = 0 := by rw [hlv, h0]; rfl
      rw [List.length_eq_zero_iff, hlineq] at this
      exact lineL_ne_nil _ _ _ _ _ this
    rw [if_neg hne]
    have hpos0 : 0 < line.val.length := by
      rw [hlineq]; exact List.length_pos_iff.mpr (lineL_ne_nil _ _ _ _ _)
    step as ⟨c0, hc0⟩
    have hhead : line.val.head? = some c0 := by
      rw [List.head?_eq_getElem?, List.getElem?_eq_getElem hpos0]; simp [hc0]
    have hcl := lineL_head2 _ _ _ _ _ c0 (by rw [← hlineq]; exact hhead)
    have h35 : ¬ c0 = 35#u8 := by
      intro e; rw [e] at hcl; rcases hcl with e2 | ⟨e2, e3⟩
      · exact absurd e2 (by decide)
      · simp at e2
    rw [if_neg h35]
    step with is_header_line_false (alloc.vec.Vec.deref line) (by
      intro x hx
      rw [deref_val_any] at hx
      rw [hhead] at hx
      cases hx
      rcases hcl with e | ⟨e1, e2⟩
      · subst e; decide
      · refine ⟨by omega, fun e => by rw [e] at e1 e2; simp at e2⟩) as ⟨b, hb⟩
    subst hb
    simp only [Bool.false_eq_true, ite_false]
    have hsl : (KeyshareSpec.lineAt E i).length ≤ Usize.max := by rw [lineAt_length]; omega
    let sl : Slice U8 := Slice.from (KeyshareSpec.lineAt E i) hsl
    have hslv : sl.val = KeyshareSpec.lineAt E i := Slice.from_val _ _
    have hiu' : iu.val < c.present.val.length := by omega
    have hst := offer_spec inst hash c pos (alloc.vec.Vec.deref line) iu sl cc sp hiu' (by omega)
      (by rw [hslv]; exact lineAt_length _ _) (by rw [hh]; exact hchk sl hslv) hccb hsp hspc
      (by rw [deref_val_any, hlineq, hh, hiu, hslv]) (by omega) (by omega) (by rw [deref_val_any]; exact hsz)
    step with hst as ⟨res, c2, a1, a2, a3, a4⟩
    step as ⟨pos2, hpos2⟩
    refine ⟨⟨by rw [a1, hh], by rw [a4]; simp [hpl], by rw [a3, setLine_length, hll], ?_⟩, by omega, ?_, ?_⟩
    · intro i' hi' hp'
      rw [a3]
      by_cases e : i' = i
      · subst e
        rw [hiu, hslv, lineAt_setLine_same _ _ _ (by rw [hll]; omega) (lineAt_length _ _)]
      · rw [hiu, lineAt_setLine_other _ _ _ _ e]
        apply hlines i' hi'
        rw [a4] at hp'
        simpa [List.getD_eq_getElem?_getD, List.getElem?_set, show ¬ iu.val = i' by omega] using hp'
    · intro i' hi' hp'
      rw [a4]
      by_cases e : i' = i
      · subst e
        simp [List.getD_eq_getElem?_getD, List.getElem?_set, hiu, show i' < c.present.val.length by omega]
      · simpa [List.getD_eq_getElem?_getD, List.getElem?_set, show ¬ iu.val = i' by omega] using hp'
    · intro i' hi' hR'
      have e := rendered_inj inst hash h E i' i line.val hR' hR0
      subst e
      rw [a4]
      simp [List.getD_eq_getElem?_getD, List.getElem?_set, hiu, show i' < c.present.val.length by omega]
  · have done : (Inv h E c ∧ pos.val ≤ pos.val + 1 ∧
        (∀ i < hT h, c.present.val.getD i false = true → c.present.val.getD i false = true) ∧
        (∀ i < hT h, Rendered inst hash h E i line.val → c.present.val.getD i false = true)) :=
      ⟨hinv0, by omega, fun _ _ x => x, fun i hi hR => absurd ⟨i, hi, hR⟩ hr⟩
    split
    · simp only [WP.spec_ok]; exact done
    · rename_i hne
      have hpos0 : 0 < line.val.length := by
        have : len.val ≠ 0 := fun e => hne (UScalar.eq_of_val_eq (by simp [e]))
        omega
      step as ⟨c0, hc0⟩
      split
      · simp only [WP.spec_ok]; exact done
      · rename_i h35
        have hks : line.val.take 10 = KS := by
          rcases hall with e | e | e | ⟨i, hi, hR⟩
          · rw [e] at hpos0; simp at hpos0
          · exfalso; apply h35
            rw [List.head?_eq_getElem?, List.getElem?_eq_getElem hpos0] at e
            have e' := Option.some.inj e
            rw [hc0]; simpa using e'
          · exact e
          · exact absurd ⟨i, hi, hR⟩ hr
        step with is_header_line_true (alloc.vec.Vec.deref line) (by rw [deref_val_any]; exact hks) as ⟨b, hb⟩
        subst hb
        simp only [ite_true]
        simp only [WP.spec_ok]; exact done


theorem offer_all_loop_spec (h : keyshare_core.text.Header) (E : List U8) (c : keyshare_core.text.Collector)
    (bytes : Slice U8) (lens : Slice Usize) (ls : List (List U8)) (pos start j : Usize)
    (hb : bytes.val = ls.flatten) (hl : lens.val.map (·.val) = ls.map List.length)
    (hall : ∀ l ∈ ls, Allowed inst hash h E l)
    (hT1 : hT h < 10 ^ 11) (hsz : 2 * bytes.val.length + 2 ≤ Usize.max)
    (hj : j.val ≤ ls.length) (hpos : pos.val ≤ j.val)
    (hstart : start.val = (ls.take j.val).flatten.length)
    (hinv : Inv h E c)
    (hacc : ∀ i < hT h, (∃ l ∈ ls.take j.val, Rendered inst hash h E i l) →
      c.present.val.getD i false = true) :
    keyshare_core.text.offer_all_loop inst hash c bytes lens pos start j ⦃ r => Inv h E r ∧
      ∀ i < hT h, (∃ l ∈ ls, Rendered inst hash h E i l) → r.present.val.getD i false = true ⦄ := by
  unfold keyshare_core.text.offer_all_loop
  have hlen : lens.val.length = ls.length := by
    have := congrArg List.length hl; simpa using this
  if hjl : j < Slice.len lens then
    simp only [hjl, ite_true]
    have hjl' : j.val < ls.length := by simp at hjl; omega
    step as ⟨len, hlenv⟩
    have hlen_eq : len.val = (ls[j.val]).length := by
      have := congrArg (fun l => l[j.val]?) hl
      simp only [List.getElem?_map, List.getElem?_eq_getElem hjl', List.getElem?_eq_getElem (show j.val < lens.val.length by omega), Option.map_some] at this
      rw [hlenv]; exact Option.some.inj this
    have hfl : (ls.take (j.val + 1)).flatten.length ≤ bytes.val.length := by
      rw [hb]
      have := congrArg (fun l => l.flatten.length) (List.take_append_drop (j.val + 1) ls)
      simp only [List.flatten_append, List.length_append] at this
      omega
    have hts := flatten_take_succ ls j.val hjl'
    have hbnd : start.val + len.val ≤ bytes.val.length := by omega
    step with get_line_spec bytes start len hbnd as ⟨line, hline⟩
    have hlv : line.val = ls[j.val] := by
      rw [hline, hb, hstart, hlen_eq]; exact flatten_slice ls j.val hjl'
    have hlsz : 2 * line.val.length + 2 ≤ Usize.max := by
      have : line.val.length ≤ bytes.val.length := by rw [hlv]; omega
      omega
    have hpm : pos.val < Usize.max := by
      have := lens.property
      omega
    step with offer_one_spec inst hash h E c pos len line hT1 (by rw [hlv, hlen_eq])
      (by rw [hlv]; exact hall _ (List.getElem_mem _)) hlsz hpm hinv as ⟨c1, pos1, i1, i2, i3, i4⟩
    step as ⟨start1, hstart1⟩
    step as ⟨j1, hj1⟩
    step with offer_all_loop_spec h E c1 bytes lens ls pos1 start1 j1 hb hl hall hT1 hsz (by omega) (by omega)
      (by rw [hstart1, hj1, hstart, hts, hlen_eq]) i1 (by
        intro i hi ⟨l, hl1, hl2⟩
        rw [hj1, List.take_add_one, List.getElem?_eq_getElem hjl'] at hl1
        rcases List.mem_append.mp hl1 with hm | hm
        · exact i3 i hi (hacc i hi ⟨l, hm, hl2⟩)
        · simp at hm; subst hm; exact i4 i hi (by rw [hlv]; exact hl2)) as ⟨r, r1, r2⟩
    exact ⟨r1, r2⟩
  else
    simp only [hjl, ite_false, WP.spec_ok]
    have : j.val = ls.length := by simp at hjl; omega
    refine ⟨hinv, fun i hi he => hacc i hi ?_⟩
    rw [this, List.take_length]; exact he
termination_by ls.length - j.val
decreasing_by all_goals (simp_wf; have h1 : (1#usize : Usize).val = 1 := rfl; omega)

/-- **`offer_all`**: afterwards, every line marked present holds the encoded
line, and every line whose rendering is in the input is marked present. -/
theorem offer_all_spec (h : keyshare_core.text.Header) (E : List U8) (c : keyshare_core.text.Collector)
    (bytes : Slice U8) (lens : Slice Usize) (ls : List (List U8))
    (hb : bytes.val = ls.flatten) (hl : lens.val.map (·.val) = ls.map List.length)
    (hall : ∀ l ∈ ls, Allowed inst hash h E l)
    (hT1 : hT h < 10 ^ 11) (hsz : 2 * bytes.val.length + 2 ≤ Usize.max) (hinv : Inv h E c) :
    keyshare_core.text.offer_all inst hash c bytes lens ⦃ r => Inv h E r ∧
      ∀ i < hT h, (∃ l ∈ ls, Rendered inst hash h E i l) → r.present.val.getD i false = true ⦄ := by
  unfold keyshare_core.text.offer_all
  apply offer_all_loop_spec inst hash h E c bytes lens ls _ _ _ hb hl hall hT1 hsz (by simp) (by simp)
    (by simp) hinv (by simp)


end

/-! ### The whole file -/

theorem tf_spec_ok {α} {m : Result α} {p : α → Prop} (h : WP.spec m p) :
    ∃ v, m = Result.ok v ∧ p v := by
  cases hm : m.match with
  | ok a =>
    have := Result.match.isOk.mp hm; subst this
    exact ⟨a, rfl, (WP.spec_ok a).mp h⟩
  | vis e k =>
    have := Result.match.isVis.mp hm; subst this
    exact absurd h (by simp [WP.spec_vis])
  | div =>
    have := Result.match.isDiv.mp hm; subst this
    exact absurd h (by simp [WP.spec_div])

/-- `i` as a `usize` (mod the word size). -/
def usz (i : Nat) : Usize :=
  UScalar.ofNatCore (i % 2 ^ UScalarTy.Usize.numBits) (Nat.mod_lt _ (by positivity))

theorem usz_val (i : Nat) (h : i ≤ Usize.max) : (usz i).val = i := by
  unfold usz
  rw [UScalar.ofNatCore_val_eq]
  apply Nat.mod_eq_of_lt
  have : Usize.max = 2 ^ UScalarTy.Usize.numBits - 1 := by
    simp [Usize.max, Usize.numBits_def]
  have : 0 < 2 ^ UScalarTy.Usize.numBits := by positivity
  omega

theorem usz_eq (u : Usize) : usz u.val = u := UScalar.eq_of_val_eq (usz_val _ (by scalar_tac))

theorem lineAt_le_max (E : List U8) (i : Nat) : (KeyshareSpec.lineAt E i).length ≤ Usize.max := by
  rw [lineAt_length]; scalar_tac

/-- Line `i` of `E` as a slice. -/
def lsl (E : List U8) (i : Nat) : Slice U8 := Slice.from (KeyshareSpec.lineAt E i) (lineAt_le_max E i)

theorem lsl_val (E : List U8) (i : Nat) : (lsl E i).val = KeyshareSpec.lineAt E i := Slice.from_val _ _

theorem lsl_eq (E : List U8) (i : Nat) (s : Slice U8) (h : s.val = KeyshareSpec.lineAt E i) : s = lsl E i :=
  Slice.ext _ _ (by rw [h, lsl_val])

/-- Each element of `R` (a list per `i`), with an empty line before each block but the first. -/
def fileBody (per : Nat) (R : Nat → List U8) (n : Nat) : List (List U8) :=
  (List.range n).flatMap (fun i => (if 0 < i ∧ i % per = 0 then [[]] else []) ++ [R i])

/-- The lines of an encoded file: the header line `HL`, the `T` numbered lines
`R i` (with an empty line between blocks of `per` lines), and `HL` again. -/
def fileLines (HL : List U8) (T per : Nat) (R : Nat → List U8) : List (List U8) :=
  [HL] ++ fileBody per R T ++ [HL]

theorem fileBody_succ (per : Nat) (R : Nat → List U8) (n : Nat) :
    fileBody per R (n + 1) = fileBody per R n ++ ((if 0 < n ∧ n % per = 0 then [[]] else []) ++ [R n]) := by
  simp [fileBody, List.range_succ, List.flatMap_append]

theorem fileBody_length (per : Nat) (R : Nat → List U8) (n : Nat) :
    (fileBody per R n).length = n + (if n = 0 then 0 else (n - 1) / per) := by
  induction n with
  | zero => simp [fileBody]
  | succ n ih =>
    rw [fileBody_succ, List.length_append, ih]
    simp only [Nat.add_sub_cancel, Nat.add_eq_zero_iff, one_ne_zero, and_false, ite_false]
    rcases Nat.eq_zero_or_pos n with hn | hn
    · subst hn; simp
    · have hs : (n - 1 + 1) / per = (n - 1) / per + if per ∣ n - 1 + 1 then 1 else 0 := Nat.succ_div
      rw [show n - 1 + 1 = n by omega] at hs
      by_cases hd : n % per = 0
      · have : per ∣ n := Nat.dvd_of_mod_eq_zero hd
        simp only [this, ite_true] at hs
        simp [hd, hn, show n ≠ 0 by omega]; omega
      · have : ¬ per ∣ n := fun h => hd (Nat.mod_eq_zero_of_dvd h)
        simp only [this, ite_false] at hs
        simp [hd, show n ≠ 0 by omega]; omega

theorem fileBody_get (per : Nat) (hper : 0 < per) (R : Nat → List U8) (i : Nat) :
    ∀ n, i < n → (fileBody per R n)[i + i / per]? = some (R i) := by
  intro n hn
  induction n with
  | zero => omega
  | succ n ih =>
    rw [fileBody_succ]
    by_cases hin : i < n
    · rw [List.getElem?_append_left]
      · exact ih hin
      · rw [fileBody_length, if_neg (by omega)]
        have : i / per ≤ (n - 1) / per := Nat.div_le_div_right (by omega)
        omega
    · have e : i = n := by omega
      subst e
      have key : i + i / per = (fileBody per R i).length +
          (if 0 < i ∧ i % per = 0 then [[]] else ([] : List (List U8))).length := by
        rw [fileBody_length]
        rcases Nat.eq_zero_or_pos i with h0 | h0
        · subst h0; simp
        · have hs : (i - 1 + 1) / per = (i - 1) / per + if per ∣ i - 1 + 1 then 1 else 0 := Nat.succ_div
          rw [show i - 1 + 1 = i by omega] at hs
          by_cases hd : i % per = 0
          · have : per ∣ i := Nat.dvd_of_mod_eq_zero hd
            simp only [this, ite_true] at hs
            simp [hd, h0, show i ≠ 0 by omega]; omega
          · have : ¬ per ∣ i := fun h => hd (Nat.mod_eq_zero_of_dvd h)
            simp only [this, ite_false] at hs
            simp [hd, show i ≠ 0 by omega]; omega
      rw [key, List.getElem?_append_right (by omega), Nat.add_sub_cancel_left,
        List.getElem?_append_right (by omega), Nat.sub_self]
      rfl

theorem fileLines_get (HL : List U8) (T per : Nat) (hper : 0 < per) (R : Nat → List U8) (i : Nat)
    (hi : i < T) : (fileLines HL T per R).getD (1 + i + i / per) [] = R i := by
  unfold fileLines
  have := fileBody_get per hper R i T hi
  have hl : i + i / per < (fileBody per R T).length := by
    by_contra hc
    rw [List.getElem?_eq_none (by omega)] at this
    exact absurd this (by simp)
  rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by simp; omega),
    show 1 + i + i / per = (i + i / per) + 1 by omega, List.singleton_append, List.getElem?_cons_succ, this]
  rfl


theorem enc_line_loop_spec (lines : alloc.vec.Vec U8) (i : Usize) (line : alloc.vec.Vec U8) (c : Usize)
    (hc : c.val ≤ 20) (hi : i.val * 20 + 20 ≤ lines.val.length)
    (hl : line.val = (List.range c.val).map (fun q => lines.val.getD (i.val * 20 + q) 0#u8)) :
    keyshare_core.text.encode_loop0_loop0 lines i line c ⦃ r =>
      r.val = KeyshareSpec.lineAt lines.val i.val ⦄ := by
  unfold keyshare_core.text.encode_loop0_loop0
  have h20 := T_LINE_BYTES_val
  if h : c < keyshare_core.text.LINE_BYTES then
    simp only [h, ite_true]
    have hc20 : c.val < 20 := by scalar_tac
    have hmax : lines.val.length ≤ Usize.max := by scalar_tac
    step as ⟨i1, hi1⟩
    rw [h20] at hi1
    step as ⟨i2, hi2⟩
    step as ⟨x, hx⟩
    have : line.val.length < Usize.max := by rw [hl]; simp; omega
    step as ⟨l1, hl1⟩
    step as ⟨c1, hc1⟩
    step with enc_line_loop_spec lines i l1 c1 (by omega) hi (by
      rw [hl1, hl, hc1, List.range_succ, List.map_append, hx]
      simp only [List.map_cons, List.map_nil]
      rw [List.getD_eq_getElem _ _ (by omega)]
      congr 3; omega) as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : c.val = 20 := by scalar_tac
    rw [hl, this]; rfl
termination_by 20 - c.val
decreasing_by all_goals scalar_tac

theorem lens_sep_spec (lens : alloc.vec.Vec Usize) (i6 per : Usize) (hper : 0 < per.val)
    (hl : lens.val.length < Usize.max) :
    (if i6 > 0#usize
      then
        do
        let i7 ← i6 % per
        if i7 = 0#usize
        then alloc.vec.Vec.push lens 0#usize
        else ok lens
      else ok lens) ⦃ l => l.val.map (·.val) = lens.val.map (·.val) ++
        (if 0 < i6.val ∧ i6.val % per.val = 0 then [0] else []) ⦄ := by
  split
  · rename_i hpos
    have hp : 0 < i6.val := by scalar_tac
    step as ⟨i7, hi7⟩
    split
    · rename_i h0
      have hz : i6.val % per.val = 0 := by rw [← hi7, h0]; rfl
      step as ⟨l, hl'⟩
      simp [hl', hz, hp]
    · rename_i h0
      have hz : i6.val % per.val ≠ 0 := by
        intro e; apply h0; apply UScalar.eq_of_val_eq; rw [hi7, e]; rfl
      simp [hz]
  · rename_i hpos
    have hp : ¬ 0 < i6.val := by scalar_tac
    simp [hp]

theorem grpL_len (cs : List U8) (j : Nat) : (grpL cs j).length ≤ 2 * (cs.length - j) := by
  unfold grpL
  rw [List.length_flatMap]
  have : ∀ x ∈ (List.range' j (cs.length - j)).map
      (fun a => ((if a % 4 = 0 then [32#u8] else []) ++ [cs.getD a 0#u8]).length), x ≤ 2 := by
    intro x hx
    simp only [List.mem_map] at hx
    obtain ⟨a, _, rfl⟩ := hx
    split <;> simp
  have h2 := List.sum_le_card_nsmul _ 2 this
  simp only [List.length_map, List.length_range', smul_eq_mul] at h2
  omega

theorem lineL_len (T i : Nat) (line : List U8) (c : Nat) (sp : List U8) (hT : T < 10 ^ 12)
    (hi : i + 1 < 10 ^ 12) (hl : line.length = 20) (hsp : sp.length = 24) :
    (lineL T i line c sp).length ≤ 100 := by
  unfold lineL
  have h1 := decL_length T 12 (by norm_num) hT
  have h2 := decL_length (i + 1) 12 (by norm_num) hi
  have h4 : (b32L line).length = 32 := b32L_length 4 line (by omega)
  have h3 : (grpL (b32L line) 0).length = 40 := grpL_length4 _ 8 h4
  have h5 : (enc30L c).length = 6 := enc30L_length c
  have h6 : (grpL sp 0).length = 30 := grpL_length4 sp 6 (by omega)
  simp only [List.length_append, List.length_replicate, List.length_cons, List.length_nil]
  omega

theorem encLines_length' (P : List U8) (bytes k p : Nat) (hk : 0 < k) :
    (encLines P bytes k p).length = KeyshareSpec.totalLines bytes k p * 20 := by
  unfold encLines
  rw [encBlocks_length P bytes k p hk _ le_rfl,
    show min (KeyshareSpec.numBlocks bytes k * k) (KeyshareSpec.dataLines bytes) = KeyshareSpec.dataLines bytes by
      have := blocks_cover bytes k hk; omega]
  rfl

theorem fileBody_flatten_succ (per : Nat) (R : Nat → List U8) (n : Nat) :
    (fileBody per R (n + 1)).flatten = (fileBody per R n).flatten ++ R n := by
  rw [fileBody_succ]; split <;> simp

theorem fileBody_lens_succ (per : Nat) (R : Nat → List U8) (n : Nat) :
    (fileBody per R (n + 1)).map List.length = (fileBody per R n).map List.length ++
      ((if 0 < n ∧ n % per = 0 then [0] else []) ++ [(R n).length]) := by
  rw [fileBody_succ]; split <;> simp

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

/-- The checksum of line `i` of `E` (0 if `line_check` fails). -/
def chkF (h : keyshare_core.text.Header) (E : List U8) (i : Nat) : Nat :=
  match (keyshare_core.text.line_check inst hash h (usz i) (lsl E i)).match with
  | .ok c => c.val
  | _ => 0

/-- The spare characters of line `i` of `E` (empty if `line_chars` fails). -/
def spF (h : keyshare_core.text.Header) (E : List U8) (i : Nat) : List U8 :=
  match (keyshare_core.text.line_chars inst hash h (usz i) (lsl E i)).match with
  | .ok p => p.2.val
  | _ => []

/-- Numbered line `i` of the file for header `h` and encoded lines `E`. -/
def RL (h : keyshare_core.text.Header) (E : List U8) (i : Nat) : List U8 :=
  lineL (hT h) i (KeyshareSpec.lineAt E i) (chkF inst hash h E i) (spF inst hash h E i)

theorem chkF_eq (h : keyshare_core.text.Header) (E : List U8) (i : Nat) (iu : Usize) (sl : Slice U8) (c : U32)
    (hiu : iu.val = i) (hs : sl.val = KeyshareSpec.lineAt E i)
    (hc : keyshare_core.text.line_check inst hash h iu sl = ok c) : chkF inst hash h E i = c.val := by
  have e1 : iu = usz i := by rw [← hiu, usz_eq]
  have e2 : sl = lsl E i := lsl_eq E i sl hs
  unfold chkF; rw [← e1, ← e2, hc]; simp

theorem spF_eq (h : keyshare_core.text.Header) (E : List U8) (i : Nat) (iu : Usize) (sl : Slice U8)
    (p : alloc.vec.Vec U8 × alloc.vec.Vec U8)
    (hiu : iu.val = i) (hs : sl.val = KeyshareSpec.lineAt E i)
    (hp : keyshare_core.text.line_chars inst hash h iu sl = ok p) : spF inst hash h E i = p.2.val := by
  have e1 : iu = usz i := by rw [← hiu, usz_eq]
  have e2 : sl = lsl E i := lsl_eq E i sl hs
  unfold spF; rw [← e1, ← e2, hp]; simp

theorem rendered_RL (h : keyshare_core.text.Header) (E : List U8) (i : Nat) (iu : Usize) (c : U32)
    (p : alloc.vec.Vec U8 × alloc.vec.Vec U8)
    (hiu : iu.val = i) (hcb : c.val < 2 ^ 30)
    (hc : keyshare_core.text.line_check inst hash h iu (lsl E i) = ok c)
    (hp : keyshare_core.text.line_chars inst hash h iu (lsl E i) = ok p)
    (hp2 : p.2.val.length = 24) (hp2c : AllChr p.2.val) :
    Rendered inst hash h E i (RL inst hash h E i) :=
  ⟨iu, c, p.2.val, hiu, hcb, fun sl hs => by rw [lsl_eq E i sl hs]; exact hc, hp2, hp2c, by
    unfold RL; rw [chkF_eq inst hash h E i iu (lsl E i) c hiu (lsl_val E i) hc,
      spF_eq inst hash h E i iu (lsl E i) p hiu (lsl_val E i) hp]⟩


theorem enc_loop_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (lines bytes : alloc.vec.Vec U8)
    (lens : alloc.vec.Vec Usize) (total per n : Usize) (HL : List U8)
    (hk : 0 < h.k.val) (hkp : h.k.val + h.p.val ≤ 255) (hsz : 256 * (h.bytes.val + 20) ≤ Usize.max)
    (hT1 : hT h < 10 ^ 11) (hid : h.id.val.length ≤ 100) (hbig : 100 * hT h + 400 ≤ Usize.max)
    (hHL : HL.length ≤ 200) (htot : total.val = hT h) (hper : per.val = h.k.val + h.p.val)
    (hlines : lines.val.length = hT h * 20) (hn : n.val ≤ hT h)
    (hb : bytes.val = HL ++ (fileBody per.val (RL inst hash h lines.val) n.val).flatten)
    (hl : lens.val.map (·.val) = HL.length :: (fileBody per.val (RL inst hash h lines.val) n.val).map List.length)
    (hbl : bytes.val.length ≤ HL.length + 100 * n.val) (hll : lens.val.length ≤ 1 + 2 * n.val) :
    keyshare_core.text.encode_loop0 inst hash h.share h.x h.n h.t h.id h.bytes h.k h.p lines bytes lens
      total per n ⦃ r =>
      r.1.val = HL ++ (fileBody per.val (RL inst hash h lines.val) (hT h)).flatten ∧
      r.2.val.map (·.val) = HL.length :: (fileBody per.val (RL inst hash h lines.val) (hT h)).map List.length ∧
      r.1.val.length ≤ HL.length + 100 * hT h ∧ r.2.val.length ≤ 1 + 2 * hT h ⦄ := by
  unfold keyshare_core.text.encode_loop0
  if hlt : n < total then
    simp only [hlt, ite_true]
    have hnT : n.val < hT h := by scalar_tac
    have hT1' : KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val < 10 ^ 11 := hT1
    step with lens_sep_spec lens n per (by omega) (by omega) as ⟨lens1, hlens1⟩
    step with enc_line_loop_spec lines n (alloc.vec.Vec.new U8) 0#usize (by simp) (by rw [hlines]; omega)
      (by simp) as ⟨line, hline⟩
    step with render_line_spec inst hash hh h n (alloc.vec.Vec.deref line) hk hkp hsz (by omega) hnT
      (by rw [deref_val_any, hline, lineAt_length]) hid as ⟨r, c, pp, hc, hcb, hp, hp2l, hp2c, hr⟩
    have hR : r.val = RL inst hash h lines.val n.val := by
      rw [hr, RL, chkF_eq inst hash h lines.val n.val n _ c rfl (by rw [deref_val_any, hline]) hc,
        spF_eq inst hash h lines.val n.val n _ pp rfl (by rw [deref_val_any, hline]) hp,
        deref_val_any, hline]
    have hrl : r.val.length ≤ 100 := by
      rw [hr]; exact lineL_len _ _ _ _ _ (by omega) (by omega) (by rw [deref_val_any, hline, lineAt_length]) hp2l
    step with t_append_spec bytes (alloc.vec.Vec.deref r) (by rw [deref_val_any]; omega) as ⟨bytes1, hb1⟩
    have hl1len : lens1.val.length ≤ lens.val.length + 1 := by
      have := congrArg List.length hlens1; simp at this; split at this <;> simp at this <;> omega
    step as ⟨lens2, hl2⟩
    step as ⟨n1, hn1⟩
    step with enc_loop_spec hh h lines bytes1 lens2 total per n1 HL hk hkp hsz hT1 hid hbig hHL htot hper
      hlines (by omega)
      (by rw [hb1, deref_val_any, hb, hn1, fileBody_flatten_succ, hR, List.append_assoc])
      (by
        rw [hl2, List.map_append, hlens1, hl, hn1, fileBody_lens_succ]
        simp [hR])
      (by rw [hb1, deref_val_any, List.length_append, hn1]; omega)
      (by rw [hl2, hn1]; simp; omega) as ⟨res, r1, r2, r3, r4⟩
    exact ⟨r1, r2, r3, r4⟩
  else
    simp only [hlt, ite_false, WP.spec_ok]
    have : n.val = hT h := by scalar_tac
    rw [← this]
    exact ⟨hb, hl, hbl, hll⟩
termination_by hT h - n.val
decreasing_by all_goals (simp_wf; have h1 : (1#usize : Usize).val = 1 := rfl; omega)


/-- **The text encoder.** For a valid header and a payload of the right length,
`encode` returns the file's lines (one after another in `bytes`, lengths in
`lens`): the header line `HL`, then numbered line `i` (`RL … i`, the rendering
of line `i` of the FEC encoding `el`) for each `i`, with an empty line between
blocks, then `HL` again. -/
theorem text_encode_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (payload : Slice U8)
    (HL : List U8) (hv : keyshare_core.text.header_valid h = ok true) (hid : h.id.val.length = 5)
    (hbpos : 0 < h.bytes.val) (hk : 0 < h.k.val) (hkp : h.k.val + h.p.val ≤ 255)
    (hpl : payload.val.length = h.bytes.val) (hsz : 256 * (h.bytes.val + 20) ≤ Usize.max)
    (hT1 : hT h < 10 ^ 11) (hbig : 100 * hT h + 400 ≤ Usize.max)
    (hrh : keyshare_core.text.render_header inst hash h ⦃ r => r.val = HL ⦄) (hHL : HL.length ≤ 200) :
    keyshare_core.text.encode inst hash h payload ⦃ r => ∃ bytes lens el, r = some (bytes, lens) ∧
      keyshare_core.fec.encode payload h.k h.p = ok (some el) ∧ el.val.length = hT h * 20 ∧
      bytes.val = (fileLines HL (hT h) (h.k.val + h.p.val) (RL inst hash h el.val)).flatten ∧
      lens.val.map (·.val) = (fileLines HL (hT h) (h.k.val + h.p.val) (RL inst hash h el.val)).map List.length ∧
      ∀ i < hT h, Rendered inst hash h el.val i (RL inst hash h el.val i) ⦄ := by
  have hplen : payload.length = h.bytes.val := by simp [Slice.length, hpl]
  obtain ⟨o, ho, el, hoel, hel⟩ := tf_spec_ok (encode_spec payload h.k h.p ⟨by omega, hk, hkp⟩ (by omega))
  subst hoel
  have hell : el.val.length = hT h * 20 := by rw [hel, encLines_length' _ _ _ _ hk, hplen]
  have hrend : ∀ i < hT h, Rendered inst hash h el.val i (RL inst hash h el.val i) := by
    intro i hi
    have him : i ≤ Usize.max := by omega
    obtain ⟨p, hp, c, hc, hcb, -, hp2l, hp2c⟩ := tf_spec_ok (line_chars_spec inst hash hh h (usz i)
      (lsl el.val i) (by rw [lsl_val, lineAt_length]) (by omega))
    exact rendered_RL inst hash h el.val i (usz i) c p (usz_val i him) hcb hc hp hp2l hp2c
  unfold keyshare_core.text.encode
  rw [hv]
  simp only [Aeneas.Std.bind_ok, ite_true]
  have hne : ¬ (Slice.len payload != h.bytes) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; simp [hpl]
  simp only [hne, Bool.false_eq_true, ite_false]
  rw [ho]
  simp only [Aeneas.Std.bind_ok]
  step with hrh as ⟨hl, hhl⟩
  step with t_append_spec (alloc.vec.Vec.new U8) (alloc.vec.Vec.deref hl) (by simp [deref_val_any])
    as ⟨bytes0, hb0⟩
  step as ⟨lens0, hl0⟩
  step with total_lines_spec h.bytes h.k h.p hsz hk (by omega) as ⟨tot, htot⟩
  step as ⟨per, hper⟩
  step with enc_loop_spec inst hash hh h el bytes0 lens0 tot per 0#usize HL hk hkp hsz hT1 (by omega) hbig hHL
    htot hper hell (by simp) (by rw [hb0, deref_val_any, hhl]; simp [fileBody])
    (by rw [hl0]; simp [fileBody, hhl]) (by rw [hb0, deref_val_any, hhl]; simp) (by rw [hl0]; simp)
    as ⟨bytes1, lens1, r1, r2, r3, r4⟩
  step with t_append_spec bytes1 (alloc.vec.Vec.deref hl) (by rw [deref_val_any, hhl]; omega) as ⟨bytes2, hb2⟩
  have : lens1.val.length < Usize.max := by omega
  step as ⟨lens2, hl2⟩
  refine ⟨bytes2, lens2, el, rfl, rfl, hell, ?_, ?_, hrend⟩
  · rw [hb2, r1, deref_val_any, hhl, hper]; simp [fileLines]
  · rw [hl2, List.map_append, r2, hper]; simp [fileLines, hhl]

end

end KeyshareCode
