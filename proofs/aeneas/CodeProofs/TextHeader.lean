/-
The header line of the text format: `render_header` and `parse_header` are
inverse on valid headers.
-/
import CodeProofs.Text

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### The printed header, as words -/

/-- Words joined by single spaces. -/
def joinSp : List (List U8) → List U8
  | [] => []
  | t :: ts => t ++ ts.flatMap (fun u => 32#u8 :: u)

def kwKS : List U8 := [75#u8, 69#u8, 89#u8, 83#u8, 72#u8, 65#u8, 82#u8, 69#u8, 45#u8, 50#u8]
def kwSHARE : List U8 := [83#u8, 72#u8, 65#u8, 82#u8, 69#u8]
def kwCIPHER : List U8 := [67#u8, 73#u8, 80#u8, 72#u8, 69#u8, 82#u8, 84#u8, 69#u8, 88#u8, 84#u8]
def kwID : List U8 := [73#u8, 68#u8, 61#u8]
def kwX : List U8 := [88#u8, 61#u8]
def kwN : List U8 := [78#u8, 61#u8]
def kwT : List U8 := [84#u8, 61#u8]
def kwBYTES : List U8 := [66#u8, 89#u8, 84#u8, 69#u8, 83#u8, 61#u8]
def kwLINES : List U8 := [76#u8, 73#u8, 78#u8, 69#u8, 83#u8, 61#u8]
def kwCHECK : List U8 := [67#u8, 72#u8, 69#u8, 67#u8, 75#u8, 61#u8]

/-- `XXXX-XXXX`: a hyphen after the first four characters. -/
def fmtL (l : List U8) : List U8 := if l.length ≤ 4 then l else l.take 4 ++ [45#u8] ++ l.drop 4

/-- The words of the header without the checksum. -/
def hdrToks (h : keyshare_core.text.Header) : List (List U8) :=
  [kwKS, if h.share then kwSHARE else kwCIPHER, kwID ++ fmtL (b32L h.id.val)] ++
  (if h.share then [kwX ++ decL h.x.val, kwN ++ decL h.n.val, kwT ++ decL h.t.val] else []) ++
  [kwBYTES ++ decL h.bytes.val, kwLINES ++ decL h.k.val ++ [43#u8] ++ decL h.p.val]

/-- The header without ` CHECK=...`. -/
def canonL (h : keyshare_core.text.Header) : List U8 := joinSp (hdrToks h)

/-- The header line with checksum `c`. -/
def headerL (h : keyshare_core.text.Header) (c : Nat) : List U8 :=
  joinSp (hdrToks h ++ [kwCHECK ++ enc20L c])

theorem joinSp_snoc (ts : List (List U8)) (u : List U8) (h : ts ≠ []) :
    joinSp (ts ++ [u]) = joinSp ts ++ 32#u8 :: u := by
  cases ts with
  | nil => exact absurd rfl h
  | cons t ts => simp [joinSp]

theorem headerL_eq (h : keyshare_core.text.Header) (c : Nat) :
    headerL h c = canonL h ++ [32#u8] ++ kwCHECK ++ enc20L c := by
  rw [headerL, joinSp_snoc _ _ (by simp [hdrToks]), canonL]; simp

/-! ### Rendering -/

theorem fmtL_take_succ (l : List U8) (i : Nat) (hi : i < l.length) :
    fmtL (l.take (i + 1)) = fmtL (l.take i) ++ ((if i = 4 then [45#u8] else []) ++ [l[i]]) := by
  have ht : l.take (i + 1) = l.take i ++ [l[i]] := by
    rw [List.take_add_one, List.getElem?_eq_getElem hi]; rfl
  have hl : (l.take i).length = i := by simp; omega
  rw [ht]
  unfold fmtL
  rw [List.length_append, hl]
  by_cases h4 : i < 4
  · simp [show i ≤ 4 by omega, show i + 1 ≤ 4 by omega, show i ≠ 4 by omega]
  · by_cases he : i = 4
    · subst he
      simp only [List.length_singleton, show ¬ (4 + 1 ≤ 4) by omega, ite_false, le_refl, ite_true]
      rw [List.take_append_of_le_length (by omega), List.take_of_length_le (by omega),
        List.drop_append_of_le_length (by omega), List.drop_of_length_le (by omega)]
      simp
    · simp only [List.length_singleton, show ¬ (i + 1 ≤ 4) by omega, show ¬ (i ≤ 4) by omega,
        ite_false, he, List.nil_append]
      rw [List.take_append_of_le_length (by omega), List.drop_append_of_le_length (by omega)]
      simp [List.append_assoc]

theorem fmt_loop_spec (s out : alloc.vec.Vec U8) (i : Usize) (hi : i.val ≤ s.val.length)
    (hs : s.val.length ≤ 100) (ho : out.val = fmtL (s.val.take i.val)) :
    keyshare_core.text.format_id_loop s out i ⦃ r => r.val = fmtL s.val ⦄ := by
  unfold keyshare_core.text.format_id_loop
  have hmax : 1000 ≤ Usize.max := by scalar_tac
  have hol : out.val.length ≤ i.val + 1 := by
    rw [ho, fmtL]; split <;> simp <;> omega
  if h : i < alloc.vec.Vec.len s then
    simp only [h, ite_true]
    have hil : i.val < s.val.length := by simp at h; scalar_tac
    have hstep : (if i = 4#usize then alloc.vec.Vec.push out 45#u8 else ok out) ⦃ o1 =>
        o1.val = out.val ++ (if i.val = 4 then [45#u8] else []) ⦄ := by
      split
      · rename_i h4
        have : out.val.length < Usize.max := by omega
        step as ⟨o1, ho1⟩
        have : i.val = 4 := by rw [h4]; rfl
        simp [ho1, this]
      · rename_i h4
        have : i.val ≠ 4 := by intro h'; apply h4; exact UScalar.eq_of_val_eq (by simp [h'])
        simp [this]
    step with hstep as ⟨o1, ho1⟩
    step as ⟨c, hc⟩
    have : o1.val.length ≤ out.val.length + 1 := by simp only [ho1]; split <;> simp
    have : o1.val.length < Usize.max := by omega
    step as ⟨o2, ho2⟩
    step as ⟨i3, hi3⟩
    step with fmt_loop_spec s o2 i3 (by omega) hs (by
      rw [ho2, ho1, ho, hi3, hc, fmtL_take_succ _ _ hil, List.append_assoc])
      as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : s.val.length ≤ i.val := by simp at h; scalar_tac
    rw [ho, List.take_of_length_le this]
termination_by s.val.length - i.val
decreasing_by all_goals scalar_tac

theorem format_id_spec (id : Slice U8) (hid : id.val.length = 5) :
    keyshare_core.text.format_id id ⦃ r => r.val = fmtL (b32L id.val) ⦄ := by
  unfold keyshare_core.text.format_id
  have hmax : 1000 ≤ Usize.max := by scalar_tac
  step with b32_encode_spec id (by omega) as ⟨s, hs⟩
  have hsl : s.val.length = 8 := by rw [hs]; exact b32L_length 1 _ (by omega)
  step with fmt_loop_spec s (alloc.vec.Vec.new U8) 0#usize (by simp) (by omega) (by simp [fmtL]) as ⟨r, hr⟩
  rw [hr, hs]

/-- `" X=x N=n T=t"` for a share. -/
def sharePartL (h : keyshare_core.text.Header) : List U8 :=
  if h.share then
    (32#u8 :: kwX ++ decL h.x.val) ++ (32#u8 :: kwN ++ decL h.n.val) ++ (32#u8 :: kwT ++ decL h.t.val)
  else []

theorem dec_byte_len (x : U8) : (decL x.val).length ≤ 3 :=
  decL_length _ 3 (by norm_num) (by have := x.hBounds; simp at this; omega)

theorem share_part_spec (h : keyshare_core.text.Header) :
    keyshare_core.text.share_part h ⦃ r => r.val = sharePartL h ⦄ := by
  unfold keyshare_core.text.share_part sharePartL
  have hmax : 1000 ≤ Usize.max := by scalar_tac
  have hx := dec_byte_len h.x
  have hn := dec_byte_len h.n
  have ht := dec_byte_len h.t
  split
  · step as ⟨s0, hs0⟩
    step with t_append_spec (alloc.vec.Vec.new U8) s0 (by simp [hs0]; omega) as ⟨o0, ho0⟩
    step as ⟨i0, hi0⟩
    step with decimal_spec i0 (by have := h.x.hBounds; simp at this; scalar_tac) as ⟨v0, hv0⟩
    step with t_append_spec o0 (alloc.vec.Vec.deref v0) (by
      simp [deref_val_any, ho0, hs0, hv0, hi0]; omega) as ⟨o1, ho1⟩
    step as ⟨s1, hs1⟩
    step with t_append_spec o1 s1 (by simp [ho1, deref_val_any, ho0, hs0, hv0, hi0, hs1]; omega) as ⟨o2, ho2⟩
    step as ⟨i1, hi1⟩
    step with decimal_spec i1 (by have := h.n.hBounds; simp at this; scalar_tac) as ⟨v1, hv1⟩
    step with t_append_spec o2 (alloc.vec.Vec.deref v1) (by
      simp [deref_val_any, ho2, ho1, ho0, hs0, hv0, hi0, hs1, hv1, hi1]; omega) as ⟨o3, ho3⟩
    step as ⟨s2, hs2⟩
    step with t_append_spec o3 s2 (by
      simp [deref_val_any, ho3, ho2, ho1, ho0, hs0, hv0, hi0, hs1, hv1, hi1, hs2]; omega) as ⟨o4, ho4⟩
    step as ⟨i2, hi2⟩
    step with decimal_spec i2 (by have := h.t.hBounds; simp at this; scalar_tac) as ⟨v2, hv2⟩
    step with t_append_spec o4 (alloc.vec.Vec.deref v2) (by
      simp [deref_val_any, ho4, ho3, ho2, ho1, ho0, hs0, hv0, hi0, hs1, hv1, hi1, hs2, hv2, hi2]; omega)
      as ⟨o5, ho5⟩
    simp [ho5, deref_val_any, ho4, ho3, ho2, ho1, ho0, hs0, hv0, hi0, hs1, hv1, hi1, hs2, hv2, hi2,
      kwX, kwN, kwT]
  · simp

theorem kind_word_spec (h : keyshare_core.text.Header) :
    keyshare_core.text.kind_word h ⦃ r => r.val = if h.share then kwSHARE else kwCIPHER ⦄ := by
  unfold keyshare_core.text.kind_word
  split
  · step as ⟨s0, hs0⟩
    step with t_from_bytes_spec as ⟨r, hr⟩
    simp [hr, hs0, kwSHARE, *]
  · step as ⟨s0, hs0⟩
    step with t_from_bytes_spec as ⟨r, hr⟩
    simp [hr, hs0, kwCIPHER, *]

theorem fmtL_length (l : List U8) (h : l.length = 8) : (fmtL l).length = 9 := by
  simp [fmtL, h]

/-- The header fields that must be small for the header to be printed. -/
def HdrSmall (h : keyshare_core.text.Header) : Prop :=
  h.id.val.length = 5 ∧ h.bytes.val < 10 ^ 12 ∧ h.k.val < 10 ^ 12 ∧ h.p.val < 10 ^ 12

theorem canonical_spec (h : keyshare_core.text.Header) (hs : HdrSmall h) :
    keyshare_core.text.canonical h ⦃ r => r.val = canonL h ∧ r.val.length ≤ 150 ⦄ := by
  obtain ⟨hid, hb, hk, hp⟩ := hs
  unfold keyshare_core.text.canonical
  have hmax : 1000 ≤ Usize.max := by scalar_tac
  have hbl := decL_length _ 12 (by norm_num) hb
  have hkl := decL_length _ 12 (by norm_num) hk
  have hpl := decL_length _ 12 (by norm_num) hp
  have hsp : (sharePartL h).length ≤ 21 := by
    unfold sharePartL; split
    · have := dec_byte_len h.x; have := dec_byte_len h.n; have := dec_byte_len h.t
      simp [kwX, kwN, kwT]; omega
    · simp
  have hfl : (fmtL (b32L h.id.val)).length = 9 := fmtL_length _ (b32L_length 1 _ (by omega))
  step as ⟨s0, hs0⟩
  step with t_from_bytes_spec as ⟨o0, ho0⟩
  step with kind_word_spec as ⟨v0, hv0⟩
  have hv0l : v0.val.length ≤ 10 := by rw [hv0]; split <;> simp [kwSHARE, kwCIPHER]
  have ho0l : o0.val.length = 11 := by simp [ho0, hs0]
  step with t_append_spec o0 (alloc.vec.Vec.deref v0) (by simp [deref_val_any]; omega) as ⟨o1, ho1⟩
  have ho1l : o1.val.length ≤ 21 := by simp [ho1, deref_val_any]; omega
  step as ⟨s2, hs2⟩
  step with t_append_spec o1 s2 (by simp [hs2]; omega) as ⟨o2, ho2⟩
  have ho2l : o2.val.length ≤ 25 := by simp [ho2, hs2]; omega
  step with format_id_spec (alloc.vec.Vec.deref h.id) (by simp [deref_val_any, hid]) as ⟨v1, hv1⟩
  rw [deref_val_any] at hv1
  step with t_append_spec o2 (alloc.vec.Vec.deref v1) (by simp [deref_val_any, hv1, hfl]; omega) as ⟨o3, ho3⟩
  have ho3l : o3.val.length ≤ 34 := by simp [ho3, deref_val_any, hv1, hfl]; omega
  step with share_part_spec as ⟨v2, hv2⟩
  step with t_append_spec o3 (alloc.vec.Vec.deref v2) (by simp [deref_val_any, hv2]; omega) as ⟨o4, ho4⟩
  have ho4l : o4.val.length ≤ 55 := by simp [ho4, deref_val_any, hv2]; omega
  step as ⟨s6, hs6⟩
  step with t_append_spec o4 s6 (by simp [hs6]; omega) as ⟨o5, ho5⟩
  have ho5l : o5.val.length ≤ 62 := by simp [ho5, hs6]; omega
  step with decimal_spec h.bytes hb as ⟨v3, hv3⟩
  step with t_append_spec o5 (alloc.vec.Vec.deref v3) (by simp [deref_val_any, hv3]; omega) as ⟨o6, ho6⟩
  have ho6l : o6.val.length ≤ 74 := by simp [ho6, deref_val_any, hv3]; omega
  step as ⟨s8, hs8⟩
  step with t_append_spec o6 s8 (by simp [hs8]; omega) as ⟨o7, ho7⟩
  have ho7l : o7.val.length ≤ 81 := by simp [ho7, hs8]; omega
  step with decimal_spec h.k hk as ⟨v4, hv4⟩
  step with t_append_spec o7 (alloc.vec.Vec.deref v4) (by simp [deref_val_any, hv4]; omega) as ⟨o8, ho8⟩
  have ho8l : o8.val.length ≤ 93 := by simp [ho8, deref_val_any, hv4]; omega
  have : o8.val.length < Usize.max := by omega
  step as ⟨o9, ho9⟩
  step with decimal_spec h.p hp as ⟨v5, hv5⟩
  step with t_append_spec o9 (alloc.vec.Vec.deref v5) (by simp [deref_val_any, hv5, ho9]; omega) as ⟨r, hr⟩
  have hval : r.val = canonL h := by
    simp only [hr, deref_val_any, hv5, ho9, ho8, hv4, ho7, hs8, ho6, hv3, ho5, hs6, ho4, hv2, ho3, hv1,
      ho2, hs2, ho1, hv0, ho0, hs0, Array.val_to_slice, Array.make_val]
    unfold canonL hdrToks sharePartL
    split <;> simp [joinSp, kwKS, kwSHARE, kwCIPHER, kwID, kwX, kwN, kwT, kwBYTES, kwLINES]
  refine ⟨hval, ?_⟩
  simp [hr, deref_val_any, hv5, ho9]; omega

/-! ### Words of a header line -/

theorem fold_joinTail (ts : List (List U8)) (hts : ∀ u ∈ ts, u ≠ [] ∧ ∀ c ∈ u, good c) :
    ∀ (b : List U8) (l : List Nat) (cur : Nat), 0 < cur →
      let st := (ts.flatMap (fun u => 32#u8 :: u)).foldl wstep (b, l, cur)
      0 < st.2.2 ∧ (st.1, st.2.1 ++ [st.2.2]) = (b ++ ts.flatten, l ++ cur :: ts.map List.length) := by
  induction ts with
  | nil => intro b l cur hc; simp [hc]
  | cons u us ih =>
    intro b l cur hc
    obtain ⟨hu, hug⟩ := hts u (by simp)
    have hupos : 0 < u.length := List.length_pos_iff.mpr hu
    simp only [List.flatMap_cons, List.foldl_append, List.foldl_cons, wstep, isSp32, ite_true,
      show cur > 0 from hc]
    rw [fold_tok u hug, Nat.zero_add]
    obtain ⟨h1, h2⟩ := ih (fun v hv => hts v (by simp [hv])) (b ++ u) (l ++ [cur]) u.length hupos
    refine ⟨h1, ?_⟩
    rw [h2]; simp [List.append_assoc]

/-- The words of `joinSp toks`, for nonempty words of printable characters. -/
theorem wordsM_joinSp (toks : List (List U8)) (hne : toks ≠ [])
    (ht : ∀ u ∈ toks, u ≠ [] ∧ ∀ c ∈ u, good c) :
    wordsM (joinSp toks) = (toks.flatten, toks.map List.length) := by
  cases toks with
  | nil => exact absurd rfl hne
  | cons t ts =>
    obtain ⟨htn, htg⟩ := ht t (by simp)
    have htpos : 0 < t.length := List.length_pos_iff.mpr htn
    unfold wordsM joinSp
    rw [List.foldl_append, fold_tok t htg, List.nil_append, Nat.zero_add]
    obtain ⟨h1, h2⟩ := fold_joinTail ts (fun v hv => ht v (by simp [hv])) t [] t.length htpos
    simp only at h1 h2 ⊢
    rw [if_pos h1]
    simpa using h2

/-! ### Word positions -/

/-- `l[i]` for each `i`: the sum of the earlier entries. -/
def prefixSums (l : List Nat) : List Nat := (List.range l.length).map (fun i => (l.take i).sum)

theorem starts_loop_spec (lens : Slice Usize) (starts : alloc.vec.Vec Usize) (s i : Usize)
    (hi : i.val ≤ lens.val.length) (hsum : (lens.val.map (·.val)).sum ≤ Usize.max)
    (hs : s.val = ((lens.val.map (·.val)).take i.val).sum)
    (hst : starts.val.map (·.val) = (prefixSums (lens.val.map (·.val))).take i.val) :
    keyshare_core.text.starts_of_loop lens starts s i ⦃ r =>
      r.val.map (·.val) = prefixSums (lens.val.map (·.val)) ⦄ := by
  unfold keyshare_core.text.starts_of_loop
  have hlen : lens.val.length ≤ Usize.max := by scalar_tac
  have hstl : starts.val.length = i.val := by
    have := congrArg List.length hst; simp [prefixSums] at this; omega
  if h : i < Slice.len lens then
    simp only [h, ite_true]
    have hil : i.val < lens.val.length := by simp at h; scalar_tac
    have : starts.val.length < Usize.max := by omega
    step as ⟨st1, hst1⟩
    step as ⟨li, hli⟩
    have htk : ((lens.val.map (·.val)).take (i.val + 1)).sum = s.val + li.val := by
      rw [List.take_add_one, List.sum_append, ← hs]
      simp [List.getElem?_map, List.getElem?_eq_getElem hil, hli]
    have hle : ((lens.val.map (·.val)).take (i.val + 1)).sum ≤ Usize.max :=
      le_trans (List.Sublist.sum_le_sum (List.take_sublist _ _) (by simp)) hsum
    have : s.val + li.val ≤ Usize.max := by omega
    step with UScalar.add_spec (x := s) (y := li) (by scalar_tac) as ⟨s1, hs1⟩
    step as ⟨i3, hi3⟩
    step with starts_loop_spec lens st1 s1 i3 (by omega) hsum (by rw [hi3, htk, hs1]) (by
      rw [hst1, hi3, List.map_append, hst]
      simp only [prefixSums]
      rw [List.take_add_one]
      simp [List.getElem?_range, hil, hs]) as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : lens.val.length ≤ i.val := by simp at h; scalar_tac
    rw [hst, List.take_of_length_le (by simp [prefixSums]; omega)]
termination_by lens.val.length - i.val
decreasing_by all_goals scalar_tac

theorem starts_of_spec (lens : Slice Usize) (hsum : (lens.val.map (·.val)).sum ≤ Usize.max) :
    keyshare_core.text.starts_of lens ⦃ r => r.val.map (·.val) = prefixSums (lens.val.map (·.val)) ⦄ := by
  unfold keyshare_core.text.starts_of
  step with starts_loop_spec lens (alloc.vec.Vec.new Usize) 0#usize 0#usize (by simp) hsum (by simp)
    (by simp) as ⟨r, hr⟩
  exact hr

theorem flatten_word (toks : List (List U8)) (w : Nat) (hw : w < toks.length) :
    ((toks.flatten.drop ((toks.map List.length).take w).sum).take toks[w].length) = toks[w] := by
  induction toks generalizing w with
  | nil => simp at hw
  | cons t ts ih =>
    cases w with
    | zero => simp
    | succ w =>
      simp only [List.flatten_cons, List.map_cons, List.take_succ_cons, List.sum_cons, List.getElem_cons_succ]
      rw [← List.drop_drop, List.drop_left' rfl]
      exact ih w (by simpa using hw)

/-! ### Fields -/

/-- The part of `word` after `nm`, if `word` starts with `nm`. -/
def fieldL (word nm : List U8) : Option (List U8) :=
  if word.take nm.length = nm then some (word.drop nm.length) else none

theorem fieldL_app (nm rest : List U8) : fieldL (nm ++ rest) nm = some rest := by
  simp [fieldL]

theorem field_copy_spec (bytes : Slice U8) (start len : Usize) (v : alloc.vec.Vec U8) (j j0 : Usize)
    (hj0 : j0.val ≤ j.val) (hj : j.val ≤ len.val) (hb : start.val + len.val ≤ bytes.val.length)
    (hv : v.val = ((bytes.val.drop start.val).take j.val).drop j0.val) :
    keyshare_core.text.field_loop0_loop0 bytes start len v j ⦃ r =>
      r.val = ((bytes.val.drop start.val).take len.val).drop j0.val ⦄ := by
  unfold keyshare_core.text.field_loop0_loop0
  have hbl : bytes.val.length ≤ Usize.max := by scalar_tac
  if h : j < len then
    simp only [h, ite_true]
    have hjl : j.val < len.val := by scalar_tac
    step as ⟨k, hk⟩
    step as ⟨a, ha⟩
    have : v.val.length < Usize.max := by rw [hv]; simp; omega
    step as ⟨v1, hv1⟩
    step as ⟨j1, hj1⟩
    step with field_copy_spec bytes start len v1 j1 j0 (by omega) (by omega) hb (by
      rw [hv1, hv, hj1, List.take_add_one, List.drop_append_of_le_length (by simp; omega)]
      congr 1
      rw [List.getElem?_drop, List.getElem?_eq_getElem (by omega)]
      simp [ha, hk]) as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = len.val := by scalar_tac
    rw [hv, this]
termination_by len.val - j.val
decreasing_by all_goals scalar_tac

theorem field_cmp_spec (bytes : Slice U8) (start len : Usize) (nm : Slice U8) (i : Usize)
    (hi : i.val ≤ nm.val.length) (hn : nm.val.length ≤ len.val)
    (hb : start.val + len.val ≤ bytes.val.length)
    (hpre : ((bytes.val.drop start.val).take len.val).take i.val = nm.val.take i.val) :
    keyshare_core.text.field_loop0 bytes start len nm i ⦃ r =>
      r.map (·.val) = fieldL ((bytes.val.drop start.val).take len.val) nm.val ⦄ := by
  unfold keyshare_core.text.field_loop0
  have hbl : bytes.val.length ≤ Usize.max := by scalar_tac
  if h : i < Slice.len nm then
    simp only [h, ite_true]
    have hil : i.val < nm.val.length := by simp at h; scalar_tac
    step as ⟨k, hk⟩
    step as ⟨a, ha⟩
    step as ⟨b, hb'⟩
    have hwa : ((bytes.val.drop start.val).take len.val)[i.val]'(by simp; omega) = a := by
      simp [ha, hk]
    split
    · rename_i hne
      try simp only [WP.spec_ok]
      suffices hneq : ¬ ((bytes.val.drop start.val).take len.val).take nm.val.length = nm.val by
        simp [fieldL, hneq]
      intro heq
      have := congrArg (fun l => l[i.val]?) heq
      have hlt2 : i.val < ((bytes.val.drop start.val).take len.val).length := by simp; omega
      simp only [List.getElem?_take, hil, ite_true, List.getElem?_eq_getElem hlt2,
        List.getElem?_eq_getElem hil, Option.some.injEq] at this
      rw [hwa, ← hb'] at this
      simp [this] at hne
    · rename_i heq
      have hab : a = b := UScalar.eq_of_val_eq (by simpa using heq)
      step as ⟨i5, hi5⟩
      step with field_cmp_spec bytes start len nm i5 (by omega) hn hb (by
        rw [hi5, List.take_add_one, List.take_add_one, hpre]
        congr 1
        rw [List.getElem?_eq_getElem (by simp; omega), List.getElem?_eq_getElem hil, hwa, hab, hb']) as ⟨r, hr⟩
      exact hr
  else
    simp only [h, ite_false]
    have : i.val = nm.val.length := by simp at h; scalar_tac
    step with field_copy_spec bytes start len (alloc.vec.Vec.new U8) (Slice.len nm) (Slice.len nm)
      (le_refl _) (by simpa using hn) hb (by simp) as ⟨v, hv⟩
    simp only [WP.spec_ok, Option.map_some]
    unfold fieldL
    rw [this, List.take_of_length_le (le_refl _)] at hpre
    rw [if_pos hpre]
    simp [hv]
termination_by nm.val.length - i.val
decreasing_by all_goals scalar_tac

theorem field_spec (bytes : Slice U8) (start len : Usize) (nm : Slice U8)
    (hb : start.val + len.val ≤ bytes.val.length) :
    keyshare_core.text.field bytes start len nm ⦃ r =>
      r.map (·.val) = fieldL ((bytes.val.drop start.val).take len.val) nm.val ⦄ := by
  unfold keyshare_core.text.field
  if h : len < Slice.len nm then
    simp only [h, ite_true, WP.spec_ok, Option.map_none]
    unfold fieldL
    rw [if_neg]
    intro heq
    have := congrArg List.length heq
    simp at this h; scalar_tac
  else
    simp only [h, ite_false]
    step with field_cmp_spec bytes start len nm 0#usize (by simp) (by simp at h; scalar_tac) hb (by simp)
      as ⟨r, hr⟩
    exact hr

/-- The words of a line, as `words` returns them, with their starts. -/
structure WordsOf (toks : List (List U8)) (ws : Slice U8) (starts lens : Slice Usize) : Prop where
  ws_eq : ws.val = toks.flatten
  lens_eq : lens.val.map (·.val) = toks.map List.length
  starts_eq : starts.val.map (·.val) = prefixSums (toks.map List.length)

theorem field_at_spec (toks : List (List U8)) (ws : Slice U8) (starts lens : Slice Usize)
    (hw : WordsOf toks ws starts lens) (w : Usize) (hwl : w.val < toks.length) (nm : Slice U8) :
    keyshare_core.text.field_at ws starts lens w nm ⦃ r =>
      r.map (·.val) = fieldL (toks.getD w.val []) nm.val ⦄ := by
  unfold keyshare_core.text.field_at
  have hll : lens.val.length = toks.length := by have := congrArg List.length hw.lens_eq; simpa using this
  have hsl : starts.val.length = toks.length := by
    have := congrArg List.length hw.starts_eq; simpa [prefixSums] using this
  step as ⟨st, hst⟩
  step as ⟨ln, hln⟩
  have hstv : st.val = ((toks.map List.length).take w.val).sum := by
    have := congrArg (fun l => l[w.val]?) hw.starts_eq
    simp only [List.getElem?_map, List.getElem?_eq_getElem (show w.val < starts.val.length by omega),
      prefixSums, List.getElem?_range (show w.val < (toks.map List.length).length by simpa), Option.map_some,
      Option.some.injEq] at this
    rw [hst, this]
  have hlnv : ln.val = toks[w.val].length := by
    have := congrArg (fun l => l[w.val]?) hw.lens_eq
    simp only [List.getElem?_map, List.getElem?_eq_getElem (show w.val < lens.val.length by omega),
      List.getElem?_eq_getElem hwl, Option.map_some, Option.some.injEq] at this
    rw [hln, this]
  have hword := flatten_word toks w.val hwl
  have hbound : st.val + ln.val ≤ ws.val.length := by
    rw [hstv, hlnv, hw.ws_eq, List.length_flatten]
    have h1 : ((toks.map List.length).take (w.val + 1)).sum =
        ((toks.map List.length).take w.val).sum + toks[w.val].length := by
      rw [List.take_add_one, List.sum_append]; simp [List.getElem?_eq_getElem hwl]
    have h2 := List.Sublist.sum_le_sum (List.take_sublist (w.val + 1) (toks.map List.length))
      (fun _ _ => Nat.zero_le _)
    omega
  step with field_spec ws st ln nm hbound as ⟨r, hr⟩
  rw [hr, hstv, hlnv, hw.ws_eq, hword, List.getD_eq_getElem _ _ hwl]

theorem fieldL_none_of_ne (w nm : List U8) (h : w.take nm.length ≠ nm) : fieldL w nm = none := by
  simp [fieldL, h]

theorem num_at_spec (toks : List (List U8)) (ws : Slice U8) (starts lens : Slice Usize)
    (hw : WordsOf toks ws starts lens) (w : Usize) (hwl : w.val < toks.length) (nm : Slice U8) (n : Nat)
    (hf : toks.getD w.val [] = nm.val ++ decL n) (hn : n < 10 ^ 12) (hnm : n + 9 ≤ Usize.max) :
    keyshare_core.text.num_at ws starts lens w nm ⦃ r => ∃ d : Usize, r = some d ∧ d.val = n ⦄ := by
  unfold keyshare_core.text.num_at
  have hmax : 2 ^ 32 - 1 ≤ Usize.max := by scalar_tac
  step with field_at_spec toks ws starts lens hw w hwl nm as ⟨o, ho⟩
  rw [hf, fieldL_app] at ho
  cases o with
  | none => simp at ho
  | some v =>
    simp only [Option.map_some, Option.some.injEq] at ho
    simp only
    step with parse_decimal_decL (alloc.vec.Vec.deref v) n hn hnm (by rw [deref_val_any, ho])
      as ⟨r, d, hr, hd⟩
    exact ⟨d, hr, hd⟩

theorem byte_value_spec (v : Usize) (hv : v.val ≤ 255) :
    keyshare_core.text.byte_value v ⦃ r => ∃ b : U8, r = some b ∧ b.val = v.val ⦄ := by
  unfold keyshare_core.text.byte_value
  have : ¬ v > 255#usize := by scalar_tac
  simp only [this, ite_false]
  step as ⟨b, hb⟩
  exact ⟨b, rfl, by rw [hb]; simp; omega⟩

theorem byte_at_spec (toks : List (List U8)) (ws : Slice U8) (starts lens : Slice Usize)
    (hw : WordsOf toks ws starts lens) (w : Usize) (hwl : w.val < toks.length) (nm : Slice U8) (x : U8)
    (hf : toks.getD w.val [] = nm.val ++ decL x.val) :
    keyshare_core.text.byte_at ws starts lens w nm ⦃ r => r = some x ⦄ := by
  unfold keyshare_core.text.byte_at
  have hx := x.hBounds
  simp at hx
  have : 264 ≤ Usize.max := by scalar_tac
  step with num_at_spec toks ws starts lens hw w hwl nm x.val hf (by omega) (by omega) as ⟨o, d, ho, hd⟩
  subst ho
  simp only
  step with byte_value_spec d (by omega) as ⟨r, b, hr, hb⟩
  rw [hr]; congr 1; exact UScalar.eq_of_val_eq (by rw [hb, hd])

theorem word_is_spec (toks : List (List U8)) (ws : Slice U8) (starts lens : Slice Usize)
    (hw : WordsOf toks ws starts lens) (w : Usize) (hwl : w.val < toks.length) (nm : Slice U8) :
    keyshare_core.text.word_is ws starts lens w nm ⦃ r => r = decide (fieldL (toks.getD w.val []) nm.val = some []) ⦄ := by
  unfold keyshare_core.text.word_is
  step with field_at_spec toks ws starts lens hw w hwl nm as ⟨o, ho⟩
  cases o with
  | none => simp at ho; simp [← ho]
  | some v =>
    simp only [Option.map_some] at ho
    simp only
    step as ⟨b, hb⟩
    rw [← ho]
    have hv : v.length = 0 ↔ v.val = [] := by
      first | exact Iff.rfl | rw [← List.length_eq_zero_iff]
    rw [hv] at hb
    cases b
    · have : ¬ v.val = [] := by simpa using hb
      simp [this]
    · have : v.val = [] := by simpa using hb
      simp [this]

theorem parse_id_loop_spec (sl : Slice U8) (c : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ sl.val.length) (hc : c.val.length + (sl.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.parse_id_loop sl c i ⦃ r =>
      r.val = c.val ++ (sl.val.drop i.val).filter (fun x => x != 45#u8) ⦄ := by
  unfold keyshare_core.text.parse_id_loop
  if h : i < Slice.len sl then
    simp only [h, ite_true]
    have hil : i.val < sl.val.length := by simp at h; scalar_tac
    step as ⟨x, hxv⟩
    have hdrop : sl.val.drop i.val = x :: sl.val.drop (i.val + 1) := by
      rw [List.drop_eq_getElem_cons hil, hxv]
    have hstep : (if x != 45#u8 then alloc.vec.Vec.push c x else ok c) ⦃ c1 =>
        c1.val = c.val ++ (if x != 45#u8 then [x] else []) ⦄ := by
      split
      · have : c.val.length < Usize.max := by omega
        step as ⟨c1, hc1⟩
        rename_i hne
        simp [hc1, hne]
      · rename_i hne
        simp [hne]
    step with hstep as ⟨c1, hc1⟩
    step as ⟨i3, hi3⟩
    step with parse_id_loop_spec sl c1 i3 (by omega) (by rw [hc1]; split <;> simp <;> omega) as ⟨r, hr⟩
    rw [hr, hc1, hi3, hdrop, List.filter_cons, List.append_assoc]
    split <;> simp_all
  else
    simp only [h, ite_false, WP.spec_ok]
    have : sl.val.length ≤ i.val := by simp at h; scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by sl.val.length - i.val
decreasing_by all_goals scalar_tac

theorem b32L_no_hyphen (l : List U8) : (b32L l).filter (fun x => x != 45#u8) = b32L l := by
  rw [List.filter_eq_self]
  intro x hx
  obtain ⟨d, rfl⟩ := b32L_chr l x hx
  exact good_no_hyphen _ (chr_ge48 d)

theorem fmtL_filter (l : List U8) (h : ∀ x ∈ l, x ≠ 45#u8) :
    (fmtL l).filter (fun x => x != 45#u8) = l := by
  have hl : l.filter (fun x => x != 45#u8) = l := by
    rw [List.filter_eq_self]; intro x hx; simpa using h x hx
  unfold fmtL
  split
  · exact hl
  · rw [List.filter_append, List.filter_append]
    have h1 : (l.take 4).filter (fun x => x != 45#u8) = l.take 4 := by
      rw [List.filter_eq_self]; intro x hx; simpa using h x (List.mem_of_mem_take hx)
    have h2 : (l.drop 4).filter (fun x => x != 45#u8) = l.drop 4 := by
      rw [List.filter_eq_self]; intro x hx; simpa using h x (List.mem_of_mem_drop hx)
    rw [h1, h2]; simp

theorem parse_id_spec (sl : Slice U8) (id : List U8) (hid : id.length = 5) (hs : sl.val = fmtL (b32L id)) :
    keyshare_core.text.parse_id sl ⦃ r => ∃ v, r = some v ∧ v.val = id ⦄ := by
  unfold keyshare_core.text.parse_id
  have hmax : 1000 ≤ Usize.max := by scalar_tac
  have hb8 : (b32L id).length = 8 := b32L_length 1 _ (by omega)
  have hsl : sl.val.length = 9 := by rw [hs]; exact fmtL_length _ hb8
  step with parse_id_loop_spec sl (alloc.vec.Vec.new U8) 0#usize (by simp) (by simp <;> omega) as ⟨c, hc⟩
  have hcv : c.val = b32L id := by
    rw [hc, hs]; simp only [alloc.vec.Vec.new, List.nil_append, List.drop_zero]
    apply fmtL_filter
    intro x hx; obtain ⟨d, rfl⟩ := b32L_chr id x hx
    intro h; have := chr_ge48 d; rw [h] at this; simp at this
  have h8 : ¬ (alloc.vec.Vec.len c != 8#usize) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; simp [hcv, hb8]
  simp only [h8, Bool.false_eq_true, ite_false]
  step with b32_decode_b32L (alloc.vec.Vec.deref c) id (by rw [deref_val_any, hcv]) (by omega) (by omega)
    as ⟨r, w, hr, hw⟩
  exact ⟨w, hr, hw⟩

theorem plus_loop_spec (sl : Slice U8) (m : Nat) (plus i : Usize)
    (hm : m < sl.val.length) (hi : i.val ≤ sl.val.length)
    (hbefore : ∀ j < m, sl.val.getD j 0#u8 ≠ 43#u8) (hat : sl.val.getD m 0#u8 = 43#u8)
    (hp : plus.val = if i.val ≤ m then sl.val.length else m) :
    keyshare_core.text.parse_lines_field_loop0 sl plus i ⦃ r => r.val = m ⦄ := by
  unfold keyshare_core.text.parse_lines_field_loop0
  if h : i < Slice.len sl then
    simp only [h, ite_true]
    have hil : i.val < sl.val.length := by simp at h; scalar_tac
    step as ⟨x, hx⟩
    have hxg : x = sl.val.getD i.val 0#u8 := by rw [hx, List.getD_eq_getElem]
    have hstep : (if x = 43#u8 then (if plus = Slice.len sl then ok i else ok plus) else ok plus) ⦃ p1 =>
        p1.val = if i.val + 1 ≤ m then sl.val.length else m ⦄ := by
      by_cases hlt : i.val < m
      · have hne : x ≠ 43#u8 := by rw [hxg]; exact hbefore _ hlt
        simp only [hne, ite_false, WP.spec_ok, hp]
        simp [show i.val ≤ m by omega, show i.val + 1 ≤ m by omega]
      · by_cases heq : i.val = m
        · have hx43 : x = 43#u8 := by rw [hxg, heq, hat]
          have hpl : plus = Slice.len sl := by
            apply UScalar.eq_of_val_eq; rw [hp]; simp [heq]
          simp [hx43, hpl, heq]
        · have hpm : plus.val = m := by rw [hp]; simp; omega
          have hpne : plus ≠ Slice.len sl := by
            intro h'; have := congrArg (·.val) h'; simp at this; omega
          split <;> simp [hpne, hpm] <;> try omega
    step with hstep as ⟨p1, hp1⟩
    step as ⟨i3, hi3⟩
    step with plus_loop_spec sl m p1 i3 hm (by omega) hbefore hat (by rw [hp1, hi3]) as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : sl.val.length ≤ i.val := by simp at h; scalar_tac
    rw [hp]; simp; omega
termination_by sl.val.length - i.val
decreasing_by all_goals scalar_tac

theorem split_loop_spec (sl : Slice U8) (plus : Usize) (a b : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ sl.val.length) (hpl : plus.val < sl.val.length)
    (ha : a.val = (sl.val.take i.val).take plus.val) (hb : b.val = (sl.val.take i.val).drop (plus.val + 1)) :
    keyshare_core.text.parse_lines_field_loop1 sl plus a b i ⦃ r =>
      r.1.val = sl.val.take plus.val ∧ r.2.val = sl.val.drop (plus.val + 1) ⦄ := by
  unfold keyshare_core.text.parse_lines_field_loop1
  have hmax : sl.val.length ≤ Usize.max := by scalar_tac
  if h : i < Slice.len sl then
    simp only [h, ite_true]
    have hil : i.val < sl.val.length := by simp at h; scalar_tac
    have ht : sl.val.take (i.val + 1) = sl.val.take i.val ++ [sl.val[i.val]] := by
      rw [List.take_add_one, List.getElem?_eq_getElem hil]; rfl
    have hstep : (if i < plus then do
          let i2 ← Slice.index_usize sl i
          let a2 ← alloc.vec.Vec.push a i2
          ok (a2, b)
        else do
          let v ← if i > plus then do
              let i2 ← Slice.index_usize sl i
              alloc.vec.Vec.push b i2
            else ok b
          ok (a, v)) ⦃ ab =>
        ab.1.val = (sl.val.take (i.val + 1)).take plus.val ∧
        ab.2.val = (sl.val.take (i.val + 1)).drop (plus.val + 1) ⦄ := by
      have hal : a.val.length ≤ i.val := by rw [ha]; simp <;> omega
      have hbl : b.val.length ≤ i.val := by rw [hb]; simp <;> omega
      rw [ht]
      split
      · rename_i hlt
        have hlt' : i.val < plus.val := by scalar_tac
        have : a.val.length < Usize.max := by omega
        step as ⟨x, hx⟩
        step as ⟨a2, ha2⟩
        refine ⟨?_, ?_⟩
        · rw [ha2, ha, hx, List.take_of_length_le (show (sl.val.take i.val).length ≤ plus.val by simp; omega),
            List.take_of_length_le (show (sl.val.take i.val ++ [sl.val[i.val]]).length ≤ plus.val by simp; omega)]
        · rw [hb, List.drop_eq_nil_of_le (show (sl.val.take i.val).length ≤ plus.val + 1 by simp; omega),
            List.drop_eq_nil_of_le (show (sl.val.take i.val ++ [sl.val[i.val]]).length ≤ plus.val + 1 by simp; omega)]
      · rename_i hge
        have hge' : plus.val ≤ i.val := by scalar_tac
        split
        · rename_i hgt
          have hgt' : plus.val < i.val := by scalar_tac
          have : b.val.length < Usize.max := by omega
          step as ⟨x, hx⟩
          step as ⟨b2, hb2⟩
          refine ⟨?_, ?_⟩
          · rw [ha, List.take_append_of_le_length (by simp; omega)]
          · rw [hb2, hb, hx, List.drop_append_of_le_length (by simp; omega)]
        · rename_i hng
          have heq : plus.val = i.val := by scalar_tac
          simp only [Aeneas.Std.bind_ok, WP.spec_ok]
          refine ⟨?_, ?_⟩
          · rw [ha, List.take_append_of_le_length (by simp; omega)]
          · rw [hb, List.drop_eq_nil_of_le (show (sl.val.take i.val).length ≤ plus.val + 1 by simp; omega),
              List.drop_eq_nil_of_le (show (sl.val.take i.val ++ [sl.val[i.val]]).length ≤ plus.val + 1 by simp; omega)]
    step with hstep as ⟨a1, b1, ha1, hb1⟩
    step as ⟨i3, hi3⟩
    step with split_loop_spec sl plus a1 b1 i3 (by omega) hpl (by rw [ha1, hi3]) (by rw [hb1, hi3])
      as ⟨r, hr1, hr2⟩
    exact ⟨hr1, hr2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : sl.val.length ≤ i.val := by simp at h; scalar_tac
    rw [ha, hb, List.take_of_length_le this]; simp
termination_by sl.val.length - i.val
decreasing_by all_goals scalar_tac

theorem parse_lines_field_spec (sl : Slice U8) (k p : Nat) (hk : k < 10 ^ 12) (hp : p < 10 ^ 12)
    (hkm : k + 9 ≤ Usize.max) (hpm : p + 9 ≤ Usize.max)
    (hs : sl.val = decL k ++ [43#u8] ++ decL p) :
    keyshare_core.text.parse_lines_field sl ⦃ r => ∃ a b : Usize, r = some (a, b) ∧ a.val = k ∧ b.val = p ⦄ := by
  unfold keyshare_core.text.parse_lines_field
  have hmax : 2 ^ 32 - 1 ≤ Usize.max := by scalar_tac
  have hkl := decL_length _ 12 (by norm_num) hk
  have hlen : sl.val.length = (decL k).length + 1 + (decL p).length := by rw [hs]; simp <;> omega
  have hm : (decL k).length < sl.val.length := by omega
  have hbefore : ∀ j < (decL k).length, sl.val.getD j 0#u8 ≠ 43#u8 := by
    intro j hj
    rw [hs, List.getD_eq_getElem _ _ (by simp; omega), List.getElem_append_left (by simp; omega),
      List.getElem_append_left hj]
    intro h; have := (decL_digits k _ (List.getElem_mem hj)).1; rw [h] at this; simp at this
  have hat : sl.val.getD (decL k).length 0#u8 = 43#u8 := by
    rw [hs, List.getD_eq_getElem _ _ (by simp)]; simp
  step with plus_loop_spec sl (decL k).length (Slice.len sl) 0#usize hm (by simp) hbefore hat (by simp)
    as ⟨pl, hpl⟩
  have hne : ¬ pl = Slice.len sl := by
    intro h; have := congrArg (·.val) h; simp at this; omega
  simp only [hne, ite_false]
  step with split_loop_spec sl pl (alloc.vec.Vec.new U8) (alloc.vec.Vec.new U8) 0#usize (by simp)
    (by omega) (by simp) (by simp) as ⟨a, b, ha, hb⟩
  step with parse_decimal_decL (alloc.vec.Vec.deref a) k hk hkm (by
    rw [deref_val_any, ha, hpl, hs, List.append_assoc, List.take_left' rfl]) as ⟨o, ka, ho, hka⟩
  step with parse_decimal_decL (alloc.vec.Vec.deref b) p hp hpm (by
    rw [deref_val_any, hb, hpl, hs, List.drop_left' (by simp)]) as ⟨o1, pa, ho1, hpa⟩
  subst ho ho1
  simp only [WP.spec_ok]
  exact ⟨ka, pa, rfl, hka, hpa⟩

/-! ### Valid headers -/

theorem max_bytes_spec : keyshare_core.text.MAX_BYTES ⦃ r => r.val = 2 ^ 30 ⦄ := by
  unfold keyshare_core.text.MAX_BYTES
  have hnb : 30 < System.Platform.numBits := by
    rcases System.Platform.numBits_eq with h | h <;> simp [h]
  step with UScalar.ShiftLeft_IScalar_spec 1#usize 30#i32 (UScalar.size .Usize) (by simp) (by simpa using hnb) rfl
    as ⟨r, hr, _⟩
  rw [hr]
  have h32 : 2 ^ 32 - 1 ≤ Usize.max := by scalar_tac
  have : Usize.max = Usize.size - 1 := by
    first | rfl | simp [Usize.max, Usize.size] | simp [Usize.max, Usize.size, Usize.numBits, UScalar.size]
  have hpos : 0 < Usize.size := by first | simp [Usize.size] | positivity | exact Nat.pos_pow_of_pos _ (by norm_num)
  simp only [Nat.shiftLeft_eq, one_mul]
  apply Nat.mod_eq_of_lt
  omega

/-- What `header_valid` checks. -/
structure ValidFacts (h : keyshare_core.text.Header) : Prop where
  id_len : h.id.val.length = 5
  bytes_pos : 0 < h.bytes.val
  bytes_le : h.bytes.val ≤ 2 ^ 30
  k_pos : 0 < h.k.val
  k_le : h.k.val ≤ 255
  p_le : h.p.val ≤ 255 - h.k.val
  share_ok : h.share = true → 1 ≤ h.x.val ∧ h.x.val ≤ h.n.val ∧ 1 ≤ h.t.val ∧ h.t.val ≤ h.n.val
  cipher_ok : h.share = false → h.x.val = 0 ∧ h.n.val = 0 ∧ h.t.val = 0

theorem header_valid_true (h : keyshare_core.text.Header)
    (H : keyshare_core.text.header_valid h = ok true) : ValidFacts h := by
  obtain ⟨m, hmr, hm⟩ := spec_ok max_bytes_spec
  obtain ⟨lo, hlor, hlo⟩ := spec_ok (layout_ok_spec h.bytes h.k h.p)
  unfold keyshare_core.text.header_valid at H
  simp only [hmr, hlor, Aeneas.Std.bind_ok] at H
  split_ifs at H with c1 c2 c3 c4 c5 c6 c7 c8 c9 c10 c11 <;> simp at H
  all_goals
    have hid5 : h.id.val.length = 5 := by
      simp only [bne_iff_ne, ne_eq, Decidable.not_not] at c1
      have := congrArg (·.val) c1; simpa using this
    have hbpos : 0 < h.bytes.val := by
      have : h.bytes.val ≠ 0 := by intro h'; apply c2; exact UScalar.eq_of_val_eq (by simp [h'])
      omega
    have hble : h.bytes.val ≤ 2 ^ 30 := by
      have : ¬ h.bytes.val > m.val := by scalar_tac
      omega
    obtain ⟨_, hk, hk2, hp⟩ := hlo.mp c4
  · refine ⟨hid5, hbpos, hble, hk, hk2, hp, fun _ => ?_, fun h' => by simp [c5] at h'⟩
    refine ⟨?_, ?_, ?_, ?_⟩ <;> scalar_tac
  · refine ⟨hid5, hbpos, hble, hk, hk2, hp, fun h' => by simp [c5] at h', fun _ => ?_⟩
    refine ⟨?_, ?_, ?_⟩ <;> scalar_tac

/-! ### Parsing the header words -/

/-- The words of a header line with checksum `c`. -/
def toksC (h : keyshare_core.text.Header) (c : Nat) : List (List U8) := hdrToks h ++ [kwCHECK ++ enc20L c]

theorem toksC_share (h : keyshare_core.text.Header) (c : Nat) (hs : h.share = true) :
    toksC h c = [kwKS, kwSHARE, kwID ++ fmtL (b32L h.id.val), kwX ++ decL h.x.val, kwN ++ decL h.n.val,
      kwT ++ decL h.t.val, kwBYTES ++ decL h.bytes.val, kwLINES ++ decL h.k.val ++ [43#u8] ++ decL h.p.val,
      kwCHECK ++ enc20L c] := by
  simp [toksC, hdrToks, hs]

theorem toksC_cipher (h : keyshare_core.text.Header) (c : Nat) (hs : h.share = false) :
    toksC h c = [kwKS, kwCIPHER, kwID ++ fmtL (b32L h.id.val),
      kwBYTES ++ decL h.bytes.val, kwLINES ++ decL h.k.val ++ [43#u8] ++ decL h.p.val,
      kwCHECK ++ enc20L c] := by
  simp [toksC, hdrToks, hs]

theorem hdr_ext (h : keyshare_core.text.Header) (x n t : U8) (id : alloc.vec.Vec U8) (b k p : Usize)
    (hx : x = h.x) (hn : n = h.n) (ht : t = h.t) (hid : id.val = h.id.val) (hb : b.val = h.bytes.val)
    (hk : k.val = h.k.val) (hp : p.val = h.p.val) :
    ({ share := h.share, x, n, t, id, bytes := b, k, p } : keyshare_core.text.Header) = h := by
  cases h
  simp only at *
  subst hx hn ht
  have : id = _ := alloc.vec.Vec.ext _ _ hid
  subst this
  have : b = _ := UScalar.eq_of_val_eq hb
  have : k = _ := UScalar.eq_of_val_eq hk
  have : p = _ := UScalar.eq_of_val_eq hp
  subst_vars; rfl

theorem share_fields_spec (h : keyshare_core.text.Header) (c : Nat) (ws : Slice U8) (starts lens : Slice Usize)
    (hw : WordsOf (toksC h c) ws starts lens) (hv : ValidFacts h) :
    keyshare_core.text.share_fields ws starts lens h.share ⦃ r => r = some (h.x, h.n, h.t) ⦄ := by
  unfold keyshare_core.text.share_fields
  cases hsh : h.share
  · simp only [Bool.false_eq_true, ite_false, WP.spec_ok]
    obtain ⟨hx, hn, ht⟩ := hv.cipher_ok hsh
    have ex : h.x = 0#u8 := UScalar.eq_of_val_eq (by simp [hx])
    have en : h.n = 0#u8 := UScalar.eq_of_val_eq (by simp [hn])
    have et : h.t = 0#u8 := UScalar.eq_of_val_eq (by simp [ht])
    rw [ex, en, et]
  · simp only [ite_true]
    have hT := toksC_share h c hsh
    rw [hT] at hw
    step as ⟨s0, hs0⟩
    step with byte_at_spec _ ws starts lens hw 3#usize (by simp) s0 h.x (by simp [hs0, kwX]) as ⟨o, ho⟩
    subst ho
    simp only
    step as ⟨s1, hs1⟩
    step with byte_at_spec _ ws starts lens hw 4#usize (by simp) s1 h.n (by simp [hs1, kwN]) as ⟨o1, ho1⟩
    subst ho1
    simp only
    step as ⟨s2, hs2⟩
    step with byte_at_spec _ ws starts lens hw 5#usize (by simp) s2 h.t (by simp [hs2, kwT]) as ⟨o2, ho2⟩
    subst ho2
    simp

theorem parse_fields_spec (h : keyshare_core.text.Header) (c : Nat) (hc : c < 2 ^ 20)
    (ws : Slice U8) (starts lens : Slice Usize)
    (hw : WordsOf (toksC h c) ws starts lens) (hv : ValidFacts h) :
    keyshare_core.text.parse_fields ws starts lens h.share ⦃ r =>
      ∃ cc : U32, r = some (h, cc) ∧ cc.val = c ⦄ := by
  unfold keyshare_core.text.parse_fields
  have hmax : 2 ^ 32 - 1 ≤ Usize.max := by scalar_tac
  have hlenT : (toksC h c).length = if h.share then 9 else 6 := by
    unfold toksC hdrToks; split <;> simp_all
  -- the index of `BYTES=`
  have hidx : ∀ j : Nat, j < 3 → ((if h.share then 6 else 3) + j) < (toksC h c).length := by
    intro j hj; rw [hlenT]; split <;> omega
  have hbytes : (toksC h c).getD (if h.share then 6 else 3) [] = kwBYTES ++ decL h.bytes.val := by
    cases hsh : h.share
    · simp [toksC_cipher h c hsh]
    · simp [toksC_share h c hsh]
  have hlines : (toksC h c).getD ((if h.share then 6 else 3) + 1) [] =
      kwLINES ++ decL h.k.val ++ [43#u8] ++ decL h.p.val := by
    cases hsh : h.share
    · simp [toksC_cipher h c hsh]
    · simp [toksC_share h c hsh]
  have hcheck : (toksC h c).getD ((if h.share then 6 else 3) + 2) [] = kwCHECK ++ enc20L c := by
    cases hsh : h.share
    · simp [toksC_cipher h c hsh]
    · simp [toksC_share h c hsh]
  have hid : (toksC h c).getD 2 [] = kwID ++ fmtL (b32L h.id.val) := by
    cases hsh : h.share
    · simp [toksC_cipher h c hsh]
    · simp [toksC_share h c hsh]
  step as ⟨s0, hs0⟩
  step with field_at_spec _ ws starts lens hw 2#usize (by rw [hlenT]; split <;> simp) s0 as ⟨o, ho⟩
  have ho' : o.map (·.val) = some (fmtL (b32L h.id.val)) := by
    rw [ho, hid, show s0.val = kwID by simp [hs0, kwID], fieldL_app]
  cases o with
  | none => simp at ho'
  | some v =>
    simp only [Option.map_some, Option.some.injEq] at ho'
    simp only
    step with parse_id_spec (alloc.vec.Vec.deref v) h.id.val hv.id_len (by rw [deref_val_any, ho'])
      as ⟨o1, idv, ho1, hidv⟩
    subst ho1
    simp only
    step with share_fields_spec h c ws starts lens hw hv as ⟨o2, ho2⟩
    subst ho2
    simp only
    have hwsp : (if h.share = true then ok 6#usize else ok 3#usize : Result Usize) ⦃ w =>
        w.val = if h.share then 6 else 3 ⦄ := by split <;> simp_all
    step with hwsp as ⟨w, hwval⟩
    step as ⟨s2, hs2⟩
    step with num_at_spec _ ws starts lens hw w (by rw [hwval]; exact hidx 0 (by omega)) s2 h.bytes.val
      (by simp only [hwval]; rw [hbytes, show s2.val = kwBYTES by simp [hs2, kwBYTES]])
      (by have := hv.bytes_le; omega) (by have := hv.bytes_le; omega) as ⟨o3, d, ho3, hd⟩
    subst ho3
    simp only
    have hw6 : w.val ≤ 6 := by rw [hwval]; split <;> omega
    step with UScalar.add_spec (x := w) (y := 1#usize) (by scalar_tac) as ⟨i, hi⟩
    step as ⟨s3, hs3⟩
    step with field_at_spec _ ws starts lens hw i (by rw [hi, hwval]; exact hidx 1 (by omega)) s3 as ⟨o4, ho4⟩
    have ho4' : o4.map (·.val) = some (decL h.k.val ++ [43#u8] ++ decL h.p.val) := by
      rw [ho4]; simp only [hi, hwval]
      rw [hlines, show s3.val = kwLINES by simp [hs3, kwLINES], List.append_assoc, List.append_assoc,
        fieldL_app, List.append_assoc]
    cases o4 with
    | none => simp at ho4'
    | some v1 =>
      simp only [Option.map_some, Option.some.injEq] at ho4'
      simp only
      have hk := hv.k_le
      have hp := hv.p_le
      step with parse_lines_field_spec (alloc.vec.Vec.deref v1) h.k.val h.p.val (by omega) (by omega)
        (by omega) (by omega) (by rw [deref_val_any, ho4']) as ⟨o5, ka, pa, ho5, hka, hpa⟩
      subst ho5
      simp only
      step with UScalar.add_spec (x := w) (y := 2#usize) (by scalar_tac) as ⟨i1, hi1⟩
      step as ⟨s5, hs5⟩
      step with field_at_spec _ ws starts lens hw i1 (by rw [hi1, hwval]; exact hidx 2 (by omega)) s5
        as ⟨o6, ho6⟩
      have ho6' : o6.map (·.val) = some (enc20L c) := by
        rw [ho6]; simp only [hi1, hwval]
        rw [hcheck, show s5.val = kwCHECK by simp [hs5, kwCHECK], fieldL_app]
      cases o6 with
      | none => simp at ho6'
      | some v2 =>
        simp only [Option.map_some, Option.some.injEq] at ho6'
        simp only
        step with decode20_enc20 (alloc.vec.Vec.deref v2) c hc (by rw [deref_val_any, ho6'])
          as ⟨o7, cc, ho7, hcc⟩
        subst ho7
        simp only [WP.spec_ok]
        refine ⟨cc, ?_, hcc⟩
        rw [hdr_ext h h.x h.n h.t idv d ka pa rfl rfl rfl hidv hd hka hpa]

theorem kw_good : ∀ c ∈ kwKS ++ kwSHARE ++ kwCIPHER ++ kwID ++ kwX ++ kwN ++ kwT ++ kwBYTES ++ kwLINES ++
    kwCHECK ++ [43#u8, 45#u8], good c := by
  have : ∀ c ∈ kwKS ++ kwSHARE ++ kwCIPHER ++ kwID ++ kwX ++ kwN ++ kwT ++ kwBYTES ++ kwLINES ++
      kwCHECK ++ [43#u8, 45#u8], 33 ≤ c.val ∧ c.val < 97 := by
    simp [kwKS, kwSHARE, kwCIPHER, kwID, kwX, kwN, kwT, kwBYTES, kwLINES, kwCHECK]
  exact fun c hc => good_of_range c (this c hc).1 (this c hc).2

theorem good_of_kw (l : List U8) (hl : l ⊆ kwKS ++ kwSHARE ++ kwCIPHER ++ kwID ++ kwX ++ kwN ++ kwT ++
    kwBYTES ++ kwLINES ++ kwCHECK ++ [43#u8, 45#u8]) : ∀ c ∈ l, good c :=
  fun c hc => kw_good c (hl hc)

theorem fmtL_mem (l : List U8) (x : U8) (hx : x ∈ fmtL l) : x ∈ l ∨ x = 45#u8 := by
  unfold fmtL at hx
  split at hx
  · exact Or.inl hx
  · simp only [List.mem_append, List.mem_singleton] at hx
    rcases hx with (hx | hx) | hx
    · exact Or.inl (List.mem_of_mem_take hx)
    · exact Or.inr hx
    · exact Or.inl (List.mem_of_mem_drop hx)

theorem toksC_good (h : keyshare_core.text.Header) (c : Nat) :
    ∀ u ∈ toksC h c, u ≠ [] ∧ ∀ x ∈ u, good x := by
  have g45 : good 45#u8 := kw_good _ (by simp)
  have g43 : good 43#u8 := kw_good _ (by simp)
  have kw : ∀ l : List U8, l ⊆ kwKS ++ kwSHARE ++ kwCIPHER ++ kwID ++ kwX ++ kwN ++ kwT ++
      kwBYTES ++ kwLINES ++ kwCHECK ++ [43#u8, 45#u8] → ∀ x ∈ l, good x := good_of_kw
  have hfmt : ∀ x ∈ fmtL (b32L h.id.val), good x := by
    intro x hx
    rcases fmtL_mem _ x hx with hx | rfl
    · obtain ⟨d, rfl⟩ := b32L_chr _ x hx; exact chr_good d
    · exact g45
  have henc : ∀ x ∈ enc20L c, good x := by
    intro x hx; obtain ⟨d, rfl⟩ := enc20L_chr c x hx; exact chr_good d
  have kwsub : ∀ (k : List U8), k ⊆ kwKS ++ kwSHARE ++ kwCIPHER ++ kwID ++ kwX ++ kwN ++ kwT ++
      kwBYTES ++ kwLINES ++ kwCHECK ++ [43#u8, 45#u8] → k ≠ [] → ∀ r : List U8, (∀ x ∈ r, good x) →
      k ++ r ≠ [] ∧ ∀ x ∈ k ++ r, good x := by
    intro k hk hne r hr
    refine ⟨by simp [hne], fun x hx => ?_⟩
    rcases List.mem_append.mp hx with hx | hx
    · exact kw k hk x hx
    · exact hr x hx
  have hlines : kwLINES ++ decL h.k.val ++ [43#u8] ++ decL h.p.val ≠ [] ∧
      ∀ x ∈ kwLINES ++ decL h.k.val ++ [43#u8] ++ decL h.p.val, good x := by
    rw [List.append_assoc, List.append_assoc]
    refine kwsub kwLINES (by intro x hx; simp [hx]) (by simp [kwLINES]) _ ?_
    intro x hx
    simp only [List.mem_append, List.mem_singleton] at hx
    rcases hx with hx | rfl | hx
    · exact decL_good _ x hx
    · exact g43
    · exact decL_good _ x hx
  have hks : kwKS ≠ [] ∧ ∀ x ∈ kwKS, good x := ⟨by simp [kwKS], kw _ (by intro x hx; simp [hx])⟩
  have hid : kwID ++ fmtL (b32L h.id.val) ≠ [] ∧ ∀ x ∈ kwID ++ fmtL (b32L h.id.val), good x :=
    kwsub kwID (by intro x hx; simp [hx]) (by simp [kwID]) _ hfmt
  have hby : kwBYTES ++ decL h.bytes.val ≠ [] ∧ ∀ x ∈ kwBYTES ++ decL h.bytes.val, good x :=
    kwsub kwBYTES (by intro x hx; simp [hx]) (by simp [kwBYTES]) _ (decL_good _)
  have hch : kwCHECK ++ enc20L c ≠ [] ∧ ∀ x ∈ kwCHECK ++ enc20L c, good x :=
    kwsub kwCHECK (by intro x hx; simp [hx]) (by simp [kwCHECK]) _ henc
  intro u hu
  cases hsh : h.share
  · rw [toksC_cipher h c hsh] at hu
    simp only [List.mem_cons, List.mem_singleton, List.not_mem_nil, or_false] at hu
    rcases hu with rfl | rfl | rfl | rfl | rfl | rfl
    · exact hks
    · exact ⟨by simp [kwCIPHER], kw _ (by intro x hx; simp [hx])⟩
    · exact hid
    · exact hby
    · exact hlines
    · exact hch
  · rw [toksC_share h c hsh] at hu
    simp only [List.mem_cons, List.mem_singleton, List.not_mem_nil, or_false] at hu
    rcases hu with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    · exact hks
    · exact ⟨by simp [kwSHARE], kw _ (by intro x hx; simp [hx])⟩
    · exact hid
    · exact kwsub kwX (by intro x hx; simp [hx]) (by simp [kwX]) _ (decL_good _)
    · exact kwsub kwN (by intro x hx; simp [hx]) (by simp [kwN]) _ (decL_good _)
    · exact kwsub kwT (by intro x hx; simp [hx]) (by simp [kwT]) _ (decL_good _)
    · exact hby
    · exact hlines
    · exact hch

theorem flatMap_sp_length (ts : List (List U8)) :
    (ts.flatMap (fun u => 32#u8 :: u)).length = ts.length + ts.flatten.length := by
  induction ts with
  | nil => simp
  | cons t ts ih => simp [List.flatMap_cons, ih]; omega

theorem flatten_le_joinSp (ts : List (List U8)) : ts.flatten.length ≤ (joinSp ts).length := by
  cases ts with
  | nil => simp [joinSp]
  | cons t ts => simp only [joinSp, List.flatten_cons, List.length_append, flatMap_sp_length]; omega

theorem headerL_toksC (h : keyshare_core.text.Header) (c : Nat) : headerL h c = joinSp (toksC h c) := rfl

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

theorem header_check_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (hs : HdrSmall h) :
    keyshare_core.text.header_check inst hash h ⦃ c => c.val < 2 ^ 20 ⦄ := by
  unfold keyshare_core.text.header_check
  have hmax : 1000 ≤ Usize.max := by scalar_tac
  step as ⟨s0, hs0⟩
  step with t_from_bytes_spec as ⟨m0, hm0⟩
  step with canonical_spec h hs as ⟨v, hv, hvl⟩
  step with t_append_spec m0 (alloc.vec.Vec.deref v) (by simp [deref_val_any, hm0, hs0]; omega) as ⟨m1, hm1⟩
  step with check20_spec inst hash hh as ⟨c, hc⟩
  exact hc

theorem render_header_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (hs : HdrSmall h) :
    keyshare_core.text.render_header inst hash h ⦃ r => ∃ c : U32,
      keyshare_core.text.header_check inst hash h = ok c ∧ c.val < 2 ^ 20 ∧
      r.val = headerL h c.val ∧ r.val.length ≤ 200 ⦄ := by
  unfold keyshare_core.text.render_header
  have hmax : 1000 ≤ Usize.max := by scalar_tac
  step with canonical_spec h hs as ⟨o, ho, hol⟩
  step as ⟨s0, hs0⟩
  step with t_append_spec o s0 (by simp [hs0]; omega) as ⟨o1, ho1⟩
  obtain ⟨c, hcr, hcv⟩ := spec_ok (header_check_spec inst hash hh h hs)
  rw [hcr, Aeneas.Std.bind_ok]
  step with encode20_spec c as ⟨e, he⟩
  step with t_append_spec o1 (alloc.vec.Vec.deref e) (by
    simp [deref_val_any, he, ho1, hs0, enc20L]; omega) as ⟨r, hr⟩
  refine ⟨hcv, ?_, ?_⟩
  · rw [headerL_eq]; simp [hr, deref_val_any, he, ho1, hs0, ho, kwCHECK]
  · simp [hr, deref_val_any, he, ho1, hs0, enc20L]; omega

theorem headerL_length (hh : HashOk inst hash) (h : keyshare_core.text.Header) (hs : HdrSmall h)
    (cc : U32) (hcc : keyshare_core.text.header_check inst hash h = ok cc) :
    (headerL h cc.val).length ≤ 200 := by
  obtain ⟨r, _, hr⟩ := spec_ok (render_header_spec inst hash hh h hs)
  obtain ⟨c', hc', _, hrv, hrl⟩ := hr
  rw [hcc] at hc'
  have e : cc = c' := by simpa using hc'
  subst e
  rw [← hrv]; exact hrl

/-- **A rendered header parses back.** -/
theorem parse_header_headerL (hh : HashOk inst hash) (h : keyshare_core.text.Header)
    (hv : keyshare_core.text.header_valid h = ok true)
    (cc : U32) (hcc : keyshare_core.text.header_check inst hash h = ok cc) (hccb : cc.val < 2 ^ 20)
    (line : Slice U8) (hl : line.val = headerL h cc.val) :
    keyshare_core.text.parse_header inst hash line ⦃ r => r = .Ok h ⦄ := by
  have F := header_valid_true h hv
  have hsm : HdrSmall h := ⟨F.id_len, by have := F.bytes_le; omega, by have := F.k_le; omega,
    by have := F.p_le; omega⟩
  have hmax : 2 ^ 32 - 1 ≤ Usize.max := by scalar_tac
  have hlen := headerL_length inst hash hh h hsm cc hcc
  have hwm : wordsM line.val = ((toksC h cc.val).flatten, (toksC h cc.val).map List.length) := by
    rw [hl, headerL_toksC]
    exact wordsM_joinSp _ (by simp [toksC]) (toksC_good h cc.val)
  have hTl : (toksC h cc.val).length = if h.share then 9 else 6 := by
    unfold toksC hdrToks; split <;> simp_all
  unfold keyshare_core.text.parse_header
  step with words_spec line (by rw [hl]; omega) as ⟨ws, lens, hws, hlens⟩
  rw [hwm] at hws hlens
  simp only at hws hlens
  have hll : lens.val.length = (toksC h cc.val).length := by
    have := congrArg List.length hlens; simpa using this
  step as ⟨b, hb⟩
  have hbf : b = false := by
    have hne : lens.length ≠ 0 := by
      show lens.val.length ≠ 0
      rw [hll, hTl]; split <;> simp
    simpa [hne] using hb
  simp only [hbf, Bool.false_eq_true, ite_false]
  have hfl : (toksC h cc.val).flatten.length ≤ 200 := by
    have := flatten_le_joinSp (toksC h cc.val)
    rw [← headerL_toksC] at this; omega
  have hsum : (lens.val.map (·.val)).sum ≤ Usize.max := by
    rw [hlens, ← List.length_flatten]; omega
  step with starts_of_spec (alloc.vec.Vec.deref lens) (by simpa [deref_val_any] using hsum) as ⟨starts, hst⟩
  have hW : WordsOf (toksC h cc.val) (alloc.vec.Vec.deref ws) (alloc.vec.Vec.deref starts)
      (alloc.vec.Vec.deref lens) := ⟨by rw [deref_val_any, hws], by rw [deref_val_any, hlens],
        by rw [deref_val_any, hst, deref_val_any, hlens]⟩
  have hgd0 : (toksC h cc.val).getD 0 [] = kwKS := by
    cases hsh : h.share
    · simp [toksC_cipher h cc.val hsh]
    · simp [toksC_share h cc.val hsh]
  have hgd1 : (toksC h cc.val).getD 1 [] = if h.share then kwSHARE else kwCIPHER := by
    cases hsh : h.share
    · simp [toksC_cipher h cc.val hsh]
    · simp [toksC_share h cc.val hsh]
  step as ⟨s4, hs4⟩
  step with word_is_spec _ _ _ _ hW 0#usize (by rw [hTl]; split <;> simp) s4 as ⟨b1, hb1⟩
  have hb1t : b1 = true := by
    rw [hb1, hgd0, show s4.val = kwKS by simp [hs4, kwKS]]
    simp [fieldL]
  simp only [hb1t, ite_true]
  have hl2 : ¬ alloc.vec.Vec.len lens < 2#usize := by
    have : lens.val.length ≥ 6 := by rw [hll, hTl]; split <;> omega
    scalar_tac
  simp only [hl2, ite_false]
  step as ⟨s8, hs8⟩
  step with word_is_spec _ _ _ _ hW 1#usize (by rw [hTl]; split <;> simp) s8 as ⟨share, hshare⟩
  have hshv : share = h.share := by
    rw [hshare, hgd1, show s8.val = kwSHARE by simp [hs8, kwSHARE]]
    cases h.share <;> simp [fieldL, kwSHARE, kwCIPHER]
  step as ⟨s12, hs12⟩
  step with word_is_spec _ _ _ _ hW 1#usize (by rw [hTl]; split <;> simp) s12 as ⟨cipher, hcipher⟩
  have hciv : cipher = !h.share := by
    rw [hcipher, hgd1, show s12.val = kwCIPHER by simp [hs12, kwCIPHER]]
    cases h.share <;> simp [fieldL, kwSHARE, kwCIPHER]
  subst hshv hciv
  have hwant : (if h.share = true then ok 9#usize else ok 6#usize : Result Usize) ⦃ w =>
      w.val = if h.share then 9 else 6 ⦄ := by
    split
    · rename_i hs; simp only [WP.spec_ok, hs, ite_true]; rfl
    · rename_i hs; simp only [WP.spec_ok, hs, Bool.false_eq_true, ite_false]; rfl
  step with hwant as ⟨want, hwantv⟩
  have hlenw : ¬ (alloc.vec.Vec.len lens != want) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq
    simp only [alloc.vec.Vec.len, Slice.len_val]
    rw [hwantv, ← hTl, ← hll]; rfl
  have hpf := parse_fields_spec h cc.val hccb _ _ _ hW F
  have hvs : keyshare_core.text.header_valid h ⦃ b => b = true ⦄ := by rw [hv]; simp
  have hcs : keyshare_core.text.header_check inst hash h ⦃ c => c = cc ⦄ := by rw [hcc]; simp
  cases hsh : h.share
  · rw [hsh] at hpf
    simp only [hsh, Bool.false_eq_true, ite_false, Bool.not_false, ite_true, hlenw]
    step with hpf as ⟨o, cc', ho, hcc'⟩
    subst ho
    simp only
    step with hvs as ⟨b2, hb2⟩
    subst hb2
    simp only [ite_true]
    step with hcs as ⟨i2, hi2⟩
    subst hi2
    have e : cc' = _ := UScalar.eq_of_val_eq hcc'
    subst e
    simp
  · rw [hsh] at hpf
    simp only [hsh, ite_true, hlenw, Bool.false_eq_true, ite_false]
    step with hpf as ⟨o, cc', ho, hcc'⟩
    subst ho
    simp only
    step with hvs as ⟨b2, hb2⟩
    subst hb2
    simp only [ite_true]
    step with hcs as ⟨i2, hi2⟩
    subst hi2
    have e : cc' = _ := UScalar.eq_of_val_eq hcc'
    subst e
    simp

end

end KeyshareCode
