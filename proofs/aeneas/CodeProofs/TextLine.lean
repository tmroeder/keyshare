/-
  The KEYSHARE-3 numbered line: its 32 data characters, its 6-character
  (30-bit) check and its 24 spare characters render as `lineL`, and a rendered
  line reads back (`readings`, `direct_line`) to its bytes and check.
-/
import CodeProofs.Text
import CodeProofs.LineCode

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### Characters, values and symbols -/


theorem LINE_CHARS_spec : keyshare_core.text.LINE_CHARS ⦃ r => r.val = 38 ⦄ := by
  unfold keyshare_core.text.LINE_CHARS keyshare_core.linecode.INFO
  step*

theorem SPARE_CHARS_spec : keyshare_core.text.SPARE_CHARS ⦃ r => r.val = 24 ⦄ := by
  unfold keyshare_core.text.SPARE_CHARS keyshare_core.linecode.SPARE
  step*

/-- Every element is an alphabet character. -/
def AllChr (l : List U8) : Prop := ∀ c ∈ l, ∃ d, c = chr d

theorem AllChr_append {a b : List U8} (ha : AllChr a) (hb : AllChr b) : AllChr (a ++ b) := by
  intro c hc; rcases List.mem_append.mp hc with h | h
  · exact ha c h
  · exact hb c h

theorem char_values_loop_spec (chars : Slice U8) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ chars.val.length) (hc : AllChr chars.val)
    (hv : v.val.length + (chars.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.char_values_loop chars v i ⦃ r => ∃ w : alloc.vec.Vec U8, r = some w ∧
      w.val.length = v.val.length + (chars.val.length - i.val) ⦄ := by
  unfold keyshare_core.text.char_values_loop
  if h : i < Slice.len chars then
    simp only [h, ite_true]
    have hil : i.val < chars.val.length := by simp at h; scalar_tac
    step as ⟨c, hcv⟩
    obtain ⟨d, hd⟩ := hc c (by rw [hcv]; exact List.getElem_mem _)
    rw [hd, ← chr_mod]
    step with b32_value_chr (d % 32) (Nat.mod_lt _ (by norm_num)) as ⟨o, x, ho, hx⟩
    subst ho
    simp only
    have : v.val.length < Usize.max := by omega
    step as ⟨v1, hv1⟩
    step as ⟨i3, hi3⟩
    step with char_values_loop_spec chars v1 i3 (by omega) hc (by rw [hv1]; simp; omega) as ⟨r, w, hr, hw⟩
    refine ⟨w, hr, ?_⟩
    rw [hw, hv1]; simp; omega
  else
    simp only [h, ite_false, WP.spec_ok]
    have : chars.val.length - i.val = 0 := by simp at h; scalar_tac
    exact ⟨v, rfl, by omega⟩
termination_by chars.val.length - i.val
decreasing_by all_goals scalar_tac

/-- **`char_values`** reads alphabet characters. -/
theorem char_values_spec (chars : Slice U8) (hc : AllChr chars.val) :
    keyshare_core.text.char_values chars ⦃ r => ∃ w : alloc.vec.Vec U8, r = some w ∧
      w.val.length = chars.val.length ⦄ := by
  unfold keyshare_core.text.char_values
  step with char_values_loop_spec chars (alloc.vec.Vec.new U8) 0#usize (by simp) hc (by simp <;> scalar_tac)
    as ⟨r, w, hr, hw⟩
  exact ⟨w, hr, by simpa using hw⟩

theorem symbols_of_loop_spec (vals : Slice U8) (syms : alloc.vec.Vec U16) (i : Usize)
    (hl : vals.val.length + 2 ≤ Usize.max) (hi : i.val ≤ vals.val.length)
    (hs : syms.val.length + (vals.val.length - i.val) / 2 ≤ Usize.max) :
    keyshare_core.text.symbols_of_loop vals syms i ⦃ r =>
      r.val.length = syms.val.length + (vals.val.length - i.val) / 2 ⦄ := by
  unfold keyshare_core.text.symbols_of_loop
  have : i.val + 1 ≤ Usize.max := by omega
  step as ⟨i1, hi1⟩
  by_cases h : i1 < Slice.len vals
  · simp only [h, ite_true]
    have hil : i1.val < vals.val.length := by simp at h; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨a1, ha1⟩
    step as ⟨a2, ha2⟩
    step with UScalar.ShiftLeft_IScalar_spec a2 5#i32 (UScalar.size .U16) (by simp) (by simp) rfl
      as ⟨a3, ha3, _⟩
    step as ⟨b, hb⟩
    step as ⟨b1, hb1⟩
    step as ⟨b2, hb2⟩
    step as ⟨s, hs'⟩
    have : syms.val.length < Usize.max := by omega
    step as ⟨syms1, hsyms1⟩
    step as ⟨i3, hi3⟩
    step with symbols_of_loop_spec vals syms1 i3 hl (by omega) (by rw [hsyms1]; simp; omega) as ⟨r, hr⟩
    rw [hr, hsyms1]; simp; omega
  · simp only [h, ite_false, WP.spec_ok]
    have : vals.val.length ≤ i1.val := by simp at h; scalar_tac
    omega
termination_by vals.val.length - i.val
decreasing_by all_goals scalar_tac

/-- **`symbols_of`**: one symbol per pair of values. -/
theorem symbols_of_spec (vals : Slice U8) (hl : vals.val.length + 2 ≤ Usize.max) :
    keyshare_core.text.symbols_of vals ⦃ r => r.val.length = vals.val.length / 2 ⦄ := by
  unfold keyshare_core.text.symbols_of
  step with symbols_of_loop_spec vals (alloc.vec.Vec.new U16) 0#usize hl (by simp) (by simp; omega) as ⟨r, hr⟩
  simpa using hr

/-- The two characters of a 10-bit symbol. -/
def symChars (s : U16) : List U8 := [chr (s.val / 32), chr s.val]

theorem symbol_chars_loop_spec (syms : Slice U16) (out : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ syms.val.length) (ho : out.val.length + 2 * (syms.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.symbol_chars_loop syms out i ⦃ r =>
      r.val = out.val ++ (syms.val.drop i.val).flatMap symChars ⦄ := by
  unfold keyshare_core.text.symbol_chars_loop
  if h : i < Slice.len syms then
    simp only [h, ite_true]
    have hil : i.val < syms.val.length := by simp at h; scalar_tac
    step as ⟨s, hsv⟩
    step with UScalar.ShiftRight_IScalar_spec s 5#i32 (by simp) (by simp) as ⟨s1, hs1, _⟩
    step as ⟨s2, hs2⟩
    step as ⟨s3, hs3⟩
    step with b32_char_spec s3 as ⟨c1, hc1⟩
    have : out.val.length < Usize.max := by omega
    step as ⟨out1, hout1⟩
    step as ⟨t, ht⟩
    step as ⟨t1, ht1⟩
    step with b32_char_spec t1 as ⟨c2, hc2⟩
    have : out1.val.length < Usize.max := by rw [hout1]; simp; omega
    step as ⟨out2, hout2⟩
    step as ⟨i3, hi3⟩
    step with symbol_chars_loop_spec syms out2 i3 (by omega) (by rw [hout2, hout1]; simp; omega) as ⟨r, hr⟩
    rw [hr, hout2, hout1, hi3, List.drop_eq_getElem_cons hil, List.flatMap_cons, ← hsv]
    have e1 : c1 = chr (s.val / 32) := by
      rw [hc1, ← chr_mod, ← chr_mod (s.val / 32)]; congr 1
      rw [hs3]; simp only [UScalar.cast_val_eq]
      have : s2.val = s.val / 32 % 32 := by
        rw [hs2]; simp only [UScalar.val_and, hs1, Nat.shiftRight_eq_div_pow]; simp [and31]
      rw [this]; simp <;> omega
    have e2 : c2 = chr s.val := by
      rw [hc2, ← chr_mod, ← chr_mod s.val]; congr 1
      rw [ht1]; simp only [UScalar.cast_val_eq]
      have : t.val = s.val % 32 := by rw [ht]; simp only [UScalar.val_and]; simp [and31]
      rw [this]; simp <;> omega
    simp [symChars, e1, e2]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : syms.val.length ≤ i.val := by simp at h; scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by syms.val.length - i.val
decreasing_by all_goals scalar_tac

/-- **`symbol_chars`** writes two alphabet characters per symbol. -/
theorem symbol_chars_spec (syms : Slice U16) (hl : 2 * syms.val.length ≤ Usize.max) :
    keyshare_core.text.symbol_chars syms ⦃ r => r.val = syms.val.flatMap symChars ⦄ := by
  unfold keyshare_core.text.symbol_chars
  step with symbol_chars_loop_spec syms (alloc.vec.Vec.new U8) 0#usize (by simp) (by simp; omega) as ⟨r, hr⟩
  simpa using hr

theorem symChars_flat_length (l : List U16) : (l.flatMap symChars).length = 2 * l.length := by
  induction l with
  | nil => simp
  | cons a t ih => simp [List.flatMap_cons, symChars, ih]; omega

theorem symChars_flat_chr (l : List U16) : AllChr (l.flatMap symChars) := by
  intro c hc
  simp only [List.mem_flatMap, symChars, List.mem_cons, List.not_mem_nil, or_false] at hc
  obtain ⟨s, -, h | h⟩ := hc <;> exact ⟨_, h⟩

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

/-- The length of the spare symbols (from `CodeProofs/LineCode.lean`). -/
theorem spares_len (info : Slice U16) (h : info.val.length = 19) :
    keyshare_core.linecode.spares info ⦃ r => r.val.length = 12 ⦄ :=
  linecode_spares_len info h

/-- **A line's characters**: its 32 base32 characters and 6 check characters,
and 24 spare characters from the alphabet. -/
theorem line_chars_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (index : Usize)
    (line : Slice U8) (hl : line.val.length = 20) (hid : h.id.val.length ≤ 100) :
    keyshare_core.text.line_chars inst hash h index line ⦃ p =>
      ∃ c : U32, keyshare_core.text.line_check inst hash h index line = ok c ∧ c.val < 2 ^ 30 ∧
        p.1.val = b32L line.val ++ enc30L c.val ∧ p.2.val.length = 24 ∧ AllChr p.2.val ⦄ := by
  unfold keyshare_core.text.line_chars
  step with b32_encode_spec line (by rw [hl]; scalar_tac) as ⟨chars, hchars⟩
  have hcl : chars.val.length = 32 := by rw [hchars]; exact b32L_length 4 line.val (by omega)
  obtain ⟨c, hcr, hcv⟩ := spec_ok (line_check_spec inst hash hh h index line hid (by omega))
  rw [hcr, Aeneas.Std.bind_ok]
  step with encode30_spec c as ⟨e, he⟩
  step with t_append_spec chars (alloc.vec.Vec.deref e) (by
    simp [deref_val_any, he, enc30L_length, hcl]; scalar_tac) as ⟨chars1, hc1⟩
  have hc1v : chars1.val = b32L line.val ++ enc30L c.val := by rw [hc1, deref_val_any, he, hchars]
  have hall : AllChr chars1.val := by
    rw [hc1v]; exact AllChr_append (b32L_chr _) (enc30L_chr _)
  have hc1l : chars1.val.length = 38 := by rw [hc1v]; simp [b32L_length 4 line.val (by omega), enc30L_length]
  step with char_values_spec (alloc.vec.Vec.deref chars1) (by rw [deref_val_any]; exact hall)
    as ⟨o, w, ho, hw⟩
  subst ho
  simp only
  rw [deref_val_any, hc1l] at hw
  step with symbols_of_spec (alloc.vec.Vec.deref w) (by rw [deref_val_any, hw]; scalar_tac) as ⟨syms, hsyms⟩
  rw [deref_val_any, hw] at hsyms
  step with spares_len (alloc.vec.Vec.deref syms) (by rw [deref_val_any, hsyms]) as ⟨sp, hsp⟩
  step with symbol_chars_spec (alloc.vec.Vec.deref sp) (by rw [deref_val_any, hsp]; scalar_tac)
    as ⟨spare, hspare⟩
  refine ⟨hcv, hc1v, ?_, ?_⟩
  · rw [hspare, symChars_flat_length, deref_val_any, hsp]
  · rw [hspare]; exact symChars_flat_chr _

/-- The first 32 characters (the data), in groups. -/
theorem data_loop_spec (out chars : alloc.vec.Vec U8) (j : Usize) (hj : j.val ≤ 32)
    (hc : 32 ≤ chars.val.length) (ho : out.val.length + 2 * (32 - j.val) ≤ Usize.max) :
    keyshare_core.text.render_line_loop1 out chars j ⦃ r =>
      r.1.val = out.val ++ grpL (chars.val.take 32) j.val ∧ r.2.val = 32 ⦄ := by
  unfold keyshare_core.text.render_line_loop1
  if h : j < 32#usize then
    simp only [h, ite_true]
    have hjl : j.val < 32 := by scalar_tac
    step as ⟨m, hm⟩
    have hstep : (if m = 0#usize then alloc.vec.Vec.push out 32#u8 else ok out) ⦃ o1 =>
        o1.val = out.val ++ (if j.val % 4 = 0 then [32#u8] else []) ⦄ := by
      split
      · rename_i hm0
        have : j.val % 4 = 0 := by have := congrArg UScalar.val hm0; simp at this; omega
        have : out.val.length < Usize.max := by omega
        step as ⟨o1, ho1⟩
        simp [ho1, *]
      · rename_i hm0
        have : j.val % 4 ≠ 0 := by intro h'; apply hm0; apply UScalar.eq_of_val_eq; simp; omega
        simp [this]
    step with hstep as ⟨o1, ho1⟩
    step as ⟨c, hcv⟩
    have : o1.val.length < Usize.max := by rw [ho1]; split <;> simp <;> omega
    step as ⟨o2, ho2⟩
    step as ⟨j1, hj1⟩
    step with data_loop_spec o2 chars j1 (by omega) hc (by rw [ho2, ho1]; split <;> simp <;> omega)
      as ⟨r, hr1, hr2⟩
    refine ⟨?_, hr2⟩
    rw [hr1, ho2, ho1, hj1]
    unfold grpL
    have htl : (chars.val.take 32).length = 32 := by simp; omega
    rw [htl, show 32 - j.val = (32 - (j.val + 1)) + 1 by omega, List.range'_succ, List.flatMap_cons]
    rw [hcv, List.getD_eq_getElem _ _ (by simp; omega)]
    simp [List.getElem_take]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = 32 := by scalar_tac
    refine ⟨?_, this⟩
    simp [grpL, this]
termination_by 32 - j.val
decreasing_by all_goals scalar_tac

/-- The rest of the 38 characters (the check), as they are. -/
theorem check_loop_spec (out chars : alloc.vec.Vec U8) (j : Usize) (hj : j.val ≤ 38)
    (hc : chars.val.length = 38) (ho : out.val.length + (38 - j.val) ≤ Usize.max) :
    keyshare_core.text.render_line_loop2 out chars j ⦃ r => r.val = out.val ++ chars.val.drop j.val ⦄ := by
  unfold keyshare_core.text.render_line_loop2
  step with LINE_CHARS_spec as ⟨lc, hlc⟩
  by_cases h : j < lc
  · simp only [h, ite_true]
    have hjl : j.val < 38 := by scalar_tac
    have hjc : j.val < chars.val.length := by omega
    step as ⟨c, hcv⟩
    have : out.val.length < Usize.max := by omega
    step as ⟨o1, ho1⟩
    have : j.val + 1 ≤ Usize.max := by scalar_tac
    step as ⟨j1, hj1⟩
    have hj1v : j1.val = j.val + 1 := by simpa using hj1
    have ho1l : o1.val.length = out.val.length + 1 := by simp [ho1]
    step with check_loop_spec o1 chars j1 (by omega) hc (by omega) as ⟨r, hr⟩
    rw [hr, ho1, hj1v, List.drop_eq_getElem_cons hjc, hcv]
    simp
  · simp only [h, ite_false, WP.spec_ok]
    have : 38 ≤ j.val := by scalar_tac
    simp [List.drop_eq_nil_of_le (show chars.val.length ≤ j.val by omega)]
termination_by 38 - j.val
decreasing_by all_goals scalar_tac

/-- The spare characters, in groups. -/
theorem groups_loop_spec (out chars : alloc.vec.Vec U8) (j : Usize) (hj : j.val ≤ chars.val.length)
    (ho : out.val.length + 2 * (chars.val.length - j.val) ≤ Usize.max) :
    keyshare_core.text.render_line_loop3 out chars j ⦃ r => r.val = out.val ++ grpL chars.val j.val ⦄ := by
  unfold keyshare_core.text.render_line_loop3
  if h : j < alloc.vec.Vec.len chars then
    simp only [h, ite_true]
    have hjl : j.val < chars.val.length := by simp at h; scalar_tac
    step as ⟨m, hm⟩
    have hstep : (if m = 0#usize then alloc.vec.Vec.push out 32#u8 else ok out) ⦃ o1 =>
        o1.val = out.val ++ (if j.val % 4 = 0 then [32#u8] else []) ⦄ := by
      split
      · rename_i hm0
        have : j.val % 4 = 0 := by have := congrArg UScalar.val hm0; simp at this; omega
        have : out.val.length < Usize.max := by omega
        step as ⟨o1, ho1⟩
        simp [ho1, *]
      · rename_i hm0
        have : j.val % 4 ≠ 0 := by intro h'; apply hm0; apply UScalar.eq_of_val_eq; simp; omega
        simp [this]
    step with hstep as ⟨o1, ho1⟩
    step as ⟨c, hc⟩
    have : o1.val.length < Usize.max := by rw [ho1]; split <;> simp <;> omega
    step as ⟨o2, ho2⟩
    step as ⟨j1, hj1⟩
    step with groups_loop_spec o2 chars j1 (by omega) (by rw [ho2, ho1]; split <;> simp <;> omega)
      as ⟨r, hr⟩
    rw [hr, ho2, ho1, hj1]
    unfold grpL
    rw [show chars.val.length - j.val = (chars.val.length - (j.val + 1)) + 1 by omega, List.range'_succ,
      List.flatMap_cons]
    rw [hc, List.getD_eq_getElem _ _ hjl]
    simp
  else
    simp only [h, ite_false, WP.spec_ok]
    have : chars.val.length - j.val = 0 := by simp at h; scalar_tac
    simp [grpL, this]
termination_by chars.val.length - j.val
decreasing_by all_goals scalar_tac

/-- A rendered numbered line: padding, the number, the 32 data characters in
groups, two spaces, the 6 check characters, ` |`, and the spare characters
`sp` in groups. -/
def lineL (total index : Nat) (line : List U8) (c : Nat) (sp : List U8) : List U8 :=
  List.replicate ((decL total).length - (decL (index + 1)).length) 32#u8 ++ decL (index + 1) ++ [32#u8] ++
    grpL (b32L line) 0 ++ [32#u8, 32#u8] ++ enc30L c ++ [32#u8, 124#u8] ++ grpL sp 0

theorem grpL_length4 (cs : List U8) (n : Nat) (hl : cs.length = 4 * n) : (grpL cs 0).length = 5 * n := by
  have key : ∀ k, k ≤ n → (grpL cs (4 * (n - k))).length = 5 * k := by
    intro k
    induction k with
    | zero => intro _; rw [grpL_end cs _ (by omega)]; simp
    | succ k ih =>
      intro hk
      rw [grpL_step cs (4 * (n - (k + 1))) (by omega) (by omega),
        show 4 * (n - (k + 1)) + 4 = 4 * (n - k) by omega]
      simp only [List.length_append, List.length_singleton, ih (by omega), List.length_take,
        List.length_drop]
      omega
  simpa using key n le_rfl

theorem render_line_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (index : Usize)
    (line : Slice U8) (hk : 0 < h.k.val) (hkp : h.k.val + h.p.val ≤ 255)
    (hsz : 256 * (h.bytes.val + 20) ≤ Usize.max)
    (htot : KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val < 10 ^ 11)
    (hi : index.val < KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val)
    (hl : line.val.length = 20) (hid : h.id.val.length ≤ 100) :
    keyshare_core.text.render_line inst hash h index line ⦃ r =>
      ∃ c : U32, ∃ p : alloc.vec.Vec U8 × alloc.vec.Vec U8,
        keyshare_core.text.line_check inst hash h index line = ok c ∧ c.val < 2 ^ 30 ∧
        keyshare_core.text.line_chars inst hash h index line = ok p ∧
        p.2.val.length = 24 ∧ AllChr p.2.val ∧
        r.val = lineL (KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val) index.val line.val c.val p.2.val ⦄ := by
  unfold keyshare_core.text.render_line
  step with total_lines_spec h.bytes h.k h.p hsz hk (by omega) as ⟨tot, htotv⟩
  step with decimal_spec tot (by rw [htotv]; omega) as ⟨v, hv⟩
  step with UScalar.add_spec (x := index) (y := 1#usize) (by scalar_tac) as ⟨i1, hi1⟩
  step with decimal_spec i1 (by rw [hi1]; simp; omega) as ⟨num, hnum⟩
  have hnl : num.val.length ≤ 12 := by rw [hnum]; exact decL_length _ 12 (by norm_num) (by rw [hi1]; simp; omega)
  have hvl : v.val.length ≤ 12 := by rw [hv]; exact decL_length _ 12 (by norm_num) (by rw [htotv]; omega)
  step with pad_loop_spec (alloc.vec.Vec.len v) (alloc.vec.Vec.new U8) (alloc.vec.Vec.len num)
    (by simp; scalar_tac) as ⟨o, ho⟩
  step with t_append_spec o (alloc.vec.Vec.deref num) (by rw [ho]; simp [deref_val]; scalar_tac)
    as ⟨o1, ho1⟩
  have : o1.val.length < Usize.max := by rw [ho1, ho]; simp [deref_val]; scalar_tac
  step as ⟨o2, ho2⟩
  obtain ⟨p, hp, c, hcr, hcv, hp1, hp2l, hp2c⟩ := spec_ok (line_chars_spec inst hash hh h index line hl hid)
  rw [hp, Aeneas.Std.bind_ok]
  obtain ⟨chars, spare⟩ := p
  simp only at hp1 hp2l hp2c
  have hcl : chars.val.length = 38 := by rw [hp1]; simp [b32L_length 4 line.val (by omega), enc30L_length]
  have hgl : (grpL (b32L line.val) 0).length = 40 := grpL_length4 _ 8 (b32L_length 4 line.val (by omega))
  have hsl : (grpL spare.val 0).length = 30 := grpL_length4 _ 6 (by rw [hp2l])
  have htake : chars.val.take 32 = b32L line.val := by
    rw [hp1, List.take_left' (b32L_length 4 line.val (by omega))]
  step with data_loop_spec o2 chars 0#usize (by simp) (by omega) (by
    rw [ho2, ho1, ho]; simp [deref_val]; scalar_tac) as ⟨o3, j, ho3, hj⟩
  rw [htake] at ho3
  have : o3.val.length < Usize.max := by simp [ho3, hgl, ho2, ho1, ho, deref_val]; scalar_tac
  step as ⟨o4, ho4⟩
  have : o4.val.length < Usize.max := by simp [ho4, ho3, hgl, ho2, ho1, ho, deref_val]; scalar_tac
  step as ⟨o5, ho5⟩
  step with check_loop_spec o5 chars j (by omega) hcl (by
    simp [ho5, ho4, ho3, hgl, ho2, ho1, ho, deref_val]; scalar_tac) as ⟨o6, ho6⟩
  have hdrop : chars.val.drop j.val = enc30L c.val := by
    rw [hj, hp1, List.drop_left' (b32L_length 4 line.val (by omega))]
  rw [hdrop] at ho6
  have : o6.val.length < Usize.max := by simp [ho6, ho5, ho4, ho3, hgl, ho2, ho1, ho, deref_val, enc30L_length]; scalar_tac
  step as ⟨o7, ho7⟩
  have : o7.val.length < Usize.max := by simp [ho7, ho6, ho5, ho4, ho3, hgl, ho2, ho1, ho, deref_val, enc30L_length]; scalar_tac
  step as ⟨o8, ho8⟩
  step with groups_loop_spec o8 spare 0#usize (by simp) (by
    simp [ho8, ho7, ho6, ho5, ho4, ho3, hgl, ho2, ho1, ho, deref_val, enc30L_length, hp2l]; scalar_tac) as ⟨r, hr⟩
  refine ⟨c, (chars, spare), hcr, hcv, rfl, hp2l, hp2c, ?_⟩
  simp [hr, ho8, ho7, ho6, ho5, ho4, ho3, ho2, ho1, ho, deref_val, hnum, lineL, hv, htotv, hi1]

end

theorem fold_grp (G : Nat) (cs : List U8) (hl : cs.length = 4 * G) (hg : ∀ c ∈ cs, good c) :
    ∀ m k, k + m = G → 0 < m → ∀ (b : List U8) (l : List Nat),
      ((cs.drop (4 * k)).take 4 ++ grpL cs (4 * k + 4)).foldl wstep (b, l, 0) =
        (b ++ cs.drop (4 * k), l ++ List.replicate (m - 1) 4, 4) := by
  intro m
  induction m with
  | zero => intro k _ h; omega
  | succ m ih =>
    intro k hk _ b l
    have hgood : ∀ c ∈ (cs.drop (4 * k)).take 4, good c :=
      fun c hc => hg c (List.mem_of_mem_drop (List.mem_of_mem_take hc))
    have htl : ((cs.drop (4 * k)).take 4).length = 4 := by simp; omega
    rw [List.foldl_append, fold_tok _ hgood, htl, Nat.zero_add]
    by_cases hm : m = 0
    · subst hm
      rw [grpL_end cs (4 * k + 4) (by omega)]
      simp only [List.foldl_nil, List.replicate_zero, List.append_nil]
      rw [List.take_of_length_le (by simp; omega)]
      simp
    · rw [grpL_step cs (4 * k + 4) (by omega) (by omega), List.append_assoc, List.foldl_append, fold_sp]
      simp only [show (4 : Nat) > 0 by norm_num, ite_true]
      rw [show 4 * k + 4 = 4 * (k + 1) by ring, show 4 * (k + 1) + 4 = 4 * (k + 1) + 4 from rfl,
        ih (k + 1) (by omega) (by omega)]
      have hd : List.drop (4 * (k + 1)) cs = List.drop 4 (List.drop (4 * k) cs) := by
        rw [List.drop_drop, show 4 * (k + 1) = 4 * k + 4 by ring]
      rw [hd, List.append_assoc, List.take_append_drop]
      simp only [List.append_assoc, List.singleton_append]
      rw [show m + 1 - 1 = (m - 1) + 1 by omega, List.replicate_succ]

theorem good124 : good 124#u8 := by
  refine ⟨by decide, by decide⟩

/-- **The words of a rendered line**: the number, the 32 data characters in 8
groups, the 6 check characters, `|`, and the 24 spare characters in 6 groups. -/
theorem wordsM_lineL (total index : Nat) (line : List U8) (c : Nat) (sp : List U8) (hl : line.length = 20)
    (hsp : sp.length = 24) (hspc : AllChr sp) :
    wordsM (lineL total index line c sp) =
      (decL (index + 1) ++ b32L line ++ enc30L c ++ [124#u8] ++ sp,
        [(decL (index + 1)).length] ++ List.replicate 8 4 ++ [6, 1] ++ List.replicate 6 4) := by
  have hcs : (b32L line).length = 32 := b32L_length 4 line (by omega)
  have hgood : ∀ x ∈ b32L line, good x := by
    intro x hx; obtain ⟨d, rfl⟩ := b32L_chr line x hx; exact chr_good d
  have hgood2 : ∀ x ∈ enc30L c, good x := by
    intro x hx; obtain ⟨d, rfl⟩ := enc30L_chr c x hx; exact chr_good d
  have hgood3 : ∀ x ∈ sp, good x := by
    intro x hx; obtain ⟨d, rfl⟩ := hspc x hx; exact chr_good d
  have hnum : 0 < (decL (index + 1)).length := by
    have := decL_ne_nil (index + 1); exact List.length_pos_iff.mpr this
  unfold wordsM lineL
  simp only [List.foldl_append, fold_sps, fold_tok _ (decL_good _), fold_sp]
  simp only [List.nil_append, Nat.zero_add, hnum, ite_true]
  have hg := fold_grp 8 (b32L line) hcs hgood 8 0 (by norm_num) (by norm_num) (decL (index + 1))
    [(decL (index + 1)).length]
  simp only [Nat.mul_zero, List.drop_zero, Nat.zero_add] at hg
  rw [grpL_step (b32L line) 0 (by norm_num) (by omega), List.append_assoc, List.foldl_append, fold_sp]
  simp only [show ¬ (0 : Nat) > 0 by norm_num, ite_false, List.drop_zero, Nat.zero_add]
  rw [hg]
  have h32 : [32#u8, 32#u8] = [32#u8] ++ [32#u8] := rfl
  rw [h32, List.foldl_append, fold_sp, fold_sp]
  simp only [show (4 : Nat) > 0 by norm_num, ite_true, show ¬ (0 : Nat) > 0 by norm_num, ite_false]
  rw [fold_tok _ hgood2]
  have h3 : [32#u8, 124#u8] = [32#u8] ++ [124#u8] := rfl
  rw [h3, List.foldl_append, fold_sp]
  simp only [enc30L_length, show (0 + 6 : Nat) > 0 by norm_num, ite_true]
  rw [fold_tok [124#u8] (fun x hx => by simp at hx; subst hx; exact good124)]
  have hg2 : ∀ (b : List U8) (l : List Nat), (List.take 4 sp ++ grpL sp 4).foldl wstep (b, l, 0) =
      (b ++ sp, l ++ List.replicate 5 4, 4) := by
    intro b l
    have := fold_grp 6 sp hsp hgood3 6 0 (by norm_num) (by norm_num) b l
    simpa using this
  rw [grpL_step sp 0 (by norm_num) (by omega)]
  simp only [List.drop_zero, Nat.zero_add, List.length_singleton]
  rw [show [32#u8] ++ List.take 4 sp ++ grpL sp 4 = [32#u8] ++ (List.take 4 sp ++ grpL sp 4) from
    List.append_assoc _ _ _, List.foldl_append, fold_sp]
  simp only [show (1 : Nat) > 0 by norm_num, ite_true]
  rw [hg2]
  simp [List.replicate_succ]

/-! ### Reading a rendered line -/

theorem strip_marks_loop_spec (ws : Slice U8) (chars : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ ws.val.length) (hc : chars.val.length + (ws.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.strip_marks_loop ws chars i ⦃ r =>
      r.val = chars.val ++ (ws.val.drop i.val).filter (fun c => c != 45#u8 && c != 124#u8) ⦄ := by
  unfold keyshare_core.text.strip_marks_loop
  if h : i < Slice.len ws then
    simp only [h, ite_true]
    have hil : i.val < ws.val.length := by simp at h; scalar_tac
    step as ⟨c, hcv⟩
    have hdrop : ws.val.drop i.val = c :: ws.val.drop (i.val + 1) := by
      rw [List.drop_eq_getElem_cons hil, hcv]
    have hstep : (if c != 45#u8 then (if c != 124#u8 then alloc.vec.Vec.push chars c else ok chars)
        else ok chars) ⦃ c1 => c1.val = chars.val ++ (if (c != 45#u8 && c != 124#u8) then [c] else []) ⦄ := by
      split
      · split
        · have : chars.val.length < Usize.max := by omega
          step as ⟨c1, hc1⟩
          rename_i h1 h2
          simp [hc1, h1, h2]
        · rename_i h1 h2
          simp [h1, h2]
      · rename_i h1
        simp [h1]
    step with hstep as ⟨c1, hc1⟩
    step as ⟨i3, hi3⟩
    step with strip_marks_loop_spec ws c1 i3 (by omega) (by rw [hc1]; split <;> simp <;> omega) as ⟨r, hr⟩
    rw [hr, hc1, hi3, hdrop, List.filter_cons, List.append_assoc]
    split <;> simp_all
  else
    simp only [h, ite_false, WP.spec_ok]
    have : ws.val.length ≤ i.val := by simp at h; scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by ws.val.length - i.val
decreasing_by all_goals scalar_tac

theorem strip_marks_spec (ws : Slice U8) (skip : Usize) (hi : skip.val ≤ ws.val.length) :
    keyshare_core.text.strip_marks ws skip ⦃ r =>
      r.val = (ws.val.drop skip.val).filter (fun c => c != 45#u8 && c != 124#u8) ⦄ := by
  unfold keyshare_core.text.strip_marks
  step with strip_marks_loop_spec ws (alloc.vec.Vec.new U8) skip hi (by simp; scalar_tac) as ⟨r, hr⟩
  simpa using hr

/-- A line of 38 to 62 alphabet characters fits. -/
theorem fits_spec (chars : alloc.vec.Vec U8) (hc : AllChr chars.val)
    (h1 : 38 ≤ chars.val.length) (h2 : chars.val.length ≤ 62) :
    keyshare_core.text.fits chars ⦃ r => r = some chars ⦄ := by
  unfold keyshare_core.text.fits
  step with LINE_CHARS_spec as ⟨lc, hlc⟩
  have hn1 : ¬ alloc.vec.Vec.len chars < lc := by scalar_tac
  simp only [hn1, ite_false]
  step with SPARE_CHARS_spec as ⟨sc, hsc⟩
  step as ⟨t, ht⟩
  have hn2 : ¬ alloc.vec.Vec.len chars > t := by scalar_tac
  simp only [hn2, ite_false]
  step with char_values_spec (alloc.vec.Vec.deref chars) (by rw [deref_val_any]; exact hc) as ⟨o, w, ho, hw⟩
  subst ho
  simp

/-- A line of more than 62 characters doesn't. -/
theorem fits_long (chars : alloc.vec.Vec U8) (h : 62 < chars.val.length) :
    keyshare_core.text.fits chars ⦃ r => r = none ⦄ := by
  unfold keyshare_core.text.fits
  step with LINE_CHARS_spec as ⟨lc, hlc⟩
  have hn1 : ¬ alloc.vec.Vec.len chars < lc := by scalar_tac
  simp only [hn1, ite_false]
  step with SPARE_CHARS_spec as ⟨sc, hsc⟩
  step as ⟨t, ht⟩
  have hn2 : alloc.vec.Vec.len chars > t := by scalar_tac
  simp [hn2]

theorem chr_not_mark (d : Nat) : (chr d != 45#u8 && chr d != 124#u8) = true := by
  have := chr_props ⟨d % 32, Nat.mod_lt _ (by norm_num)⟩
  simp only [chr_mod] at this
  obtain ⟨h97, -, -, -, h48⟩ := this
  simp only [Bool.and_eq_true, bne_iff_ne, ne_eq]
  constructor <;> intro e <;> rw [e] at h97 h48 <;> simp at h97 h48

/-- **A rendered line reads** as its number and, after it, its 62 characters. -/
theorem readings_lineL (input : Slice U8) (total index : Nat) (line : List U8) (c : Nat) (sp : List U8)
    (hl : line.length = 20) (hsp : sp.length = 24) (hspc : AllChr sp)
    (hidx : index + 1 < 10 ^ 12) (hmax : index + 1 + 9 ≤ Usize.max)
    (hin : input.val = lineL total index line c sp) (hsz : 2 * input.val.length + 2 ≤ Usize.max) :
    keyshare_core.text.readings input ⦃ r =>
      (∃ w : Usize, r.number = some w ∧ w.val = index + 1) ∧
      ∃ ch : alloc.vec.Vec U8, r.after = some ch ∧ ch.val = b32L line ++ enc30L c ++ sp ⦄ := by
  unfold keyshare_core.text.readings
  have hwm := wordsM_lineL total index line c sp hl hsp hspc
  rw [← hin] at hwm
  step with words_spec input hsz as ⟨ws, lens, hws, hlens⟩
  rw [hwm] at hws hlens
  simp only at hws hlens
  have hll : lens.val.length = 17 := by
    have := congrArg List.length hlens; simp at this; omega
  have hl0 : (lens.val.getD 0 0#usize).val = (decL (index + 1)).length := by
    have := congrArg (fun l => l.getD 0 0) hlens
    rw [List.getD_eq_getElem _ _ (by omega)]
    rw [List.getD_eq_getElem _ _ (by simp; omega), List.getElem_map] at this
    simpa using this
  step with line_number_spec (alloc.vec.Vec.deref ws) (alloc.vec.Vec.deref lens) (index + 1)
    (b32L line ++ enc30L c ++ [124#u8] ++ sp) (by rw [deref_val_any, hws]; simp only [List.append_assoc])
    (by rw [deref_val_any, hll]; omega) (by rw [deref_val_any]; exact hl0) hidx hmax
    as ⟨num, skip, w, hw1, hw2, hskip⟩
  have hsk : skip > 0#usize := by
    have : 0 < (decL (index + 1)).length := List.length_pos_iff.mpr (decL_ne_nil _)
    scalar_tac
  simp only [hsk, ite_true]
  have hcs : (b32L line).length = 32 := b32L_length 4 line (by omega)
  have hwsl : ws.val.length = (decL (index + 1)).length + 63 := by
    rw [hws]; simp [hcs, enc30L_length, hsp] <;> omega
  step with strip_marks_spec (alloc.vec.Vec.deref ws) skip (by rw [deref_val_any]; omega) as ⟨ch, hch⟩
  have hchv : ch.val = b32L line ++ enc30L c ++ sp := by
    rw [hch, deref_val_any, hws, hskip, List.append_assoc, List.append_assoc, List.append_assoc,
      List.drop_left' rfl]
    rw [List.filter_append, List.filter_append, List.filter_append]
    have hb : (b32L line).filter (fun c => c != 45#u8 && c != 124#u8) = b32L line :=
      List.filter_eq_self.mpr (fun x hx => by obtain ⟨d, rfl⟩ := b32L_chr line x hx; exact chr_not_mark d)
    have he : (enc30L c).filter (fun c => c != 45#u8 && c != 124#u8) = enc30L c :=
      List.filter_eq_self.mpr (fun x hx => by obtain ⟨d, rfl⟩ := enc30L_chr c x hx; exact chr_not_mark d)
    have hs : sp.filter (fun c => c != 45#u8 && c != 124#u8) = sp :=
      List.filter_eq_self.mpr (fun x hx => by obtain ⟨d, rfl⟩ := hspc x hx; exact chr_not_mark d)
    rw [hb, he, hs]
    simp
  have hall : AllChr ch.val := by
    rw [hchv]; exact AllChr_append (AllChr_append (b32L_chr _) (enc30L_chr _)) hspc
  have hchl : ch.val.length = 62 := by rw [hchv]; simp [hcs, enc30L_length, hsp]
  step with fits_spec ch hall (by omega) (by omega) as ⟨af, haf⟩
  step with strip_marks_spec (alloc.vec.Vec.deref ws) 0#usize (by simp) as ⟨wh, hwh⟩
  have hwhl : 62 < wh.val.length := by
    rw [hwh, deref_val_any, hws]
    simp only [List.drop_zero, List.filter_append, List.length_append]
    have hd : ((decL (index + 1)).filter (fun c => c != 45#u8 && c != 124#u8)).length =
        (decL (index + 1)).length := by
      rw [List.filter_eq_self.mpr]
      intro x hx; have := decL_digits _ x hx
      simp only [Bool.and_eq_true, bne_iff_ne, ne_eq]
      constructor <;> intro e <;> rw [e] at this <;> simp at this
    have hb : (b32L line).filter (fun c => c != 45#u8 && c != 124#u8) = b32L line :=
      List.filter_eq_self.mpr (fun x hx => by obtain ⟨d, rfl⟩ := b32L_chr line x hx; exact chr_not_mark d)
    have he : (enc30L c).filter (fun c => c != 45#u8 && c != 124#u8) = enc30L c :=
      List.filter_eq_self.mpr (fun x hx => by obtain ⟨d, rfl⟩ := enc30L_chr c x hx; exact chr_not_mark d)
    have hs : sp.filter (fun c => c != 45#u8 && c != 124#u8) = sp :=
      List.filter_eq_self.mpr (fun x hx => by obtain ⟨d, rfl⟩ := hspc x hx; exact chr_not_mark d)
    rw [hd, hb, he, hs, hcs, enc30L_length, hsp]
    have : 0 < (decL (index + 1)).length := List.length_pos_iff.mpr (decL_ne_nil _)
    omega
  step with fits_long wh hwhl as ⟨wf, hwf⟩
  exact ⟨⟨w, hw1, hw2⟩, ch, haf, hchv⟩

theorem twenty_le_max : (20 : Nat) ≤ Usize.max := by scalar_tac

theorem slice_of_spec (sl : Slice U8) (start len : Usize) (hb : start.val + len.val ≤ sl.val.length) :
    keyshare_core.text.slice_of sl start len ⦃ r => r.val = (sl.val.drop start.val).take len.val ⦄ := by
  unfold keyshare_core.text.slice_of
  exact slice_of_loop_spec sl start len (alloc.vec.Vec.new U8) 0#usize (by simp) hb (by simp)

/-- **Reading a line's bytes and check from its first 38 characters.** -/
theorem direct_line_spec (chars : Slice U8) (line : List U8) (c : Nat) (rest : List U8)
    (hl : line.length = 20) (hc : c < 2 ^ 30) (hch : chars.val = b32L line ++ enc30L c ++ rest) :
    keyshare_core.text.direct_line chars ⦃ r =>
      ∃ (l : alloc.vec.Vec U8) (w : U32), r = some (l, w) ∧ l.val = line ∧ w.val = c ⦄ := by
  unfold keyshare_core.text.direct_line
  have hcs : (b32L line).length = 32 := b32L_length 4 line (by omega)
  step with slice_of_spec chars 0#usize 32#usize (by simp [hch, hcs]) as ⟨body, hbody⟩
  have hbv : body.val = b32L line := by
    rw [hbody, hch, List.drop_zero, List.append_assoc, List.take_left' hcs]
  step with b32_decode_b32L (alloc.vec.Vec.deref body) line (by rw [deref_val_any, hbv]) (by omega)
    (by rw [hl]; exact twenty_le_max) as ⟨o, l, ho, hl'⟩
  subst ho
  simp only
  step with slice_of_spec chars 32#usize 6#usize (by simp [hch, hcs, enc30L_length] <;> omega) as ⟨tail, htail⟩
  have htv : tail.val = enc30L c := by
    rw [htail, hch, List.append_assoc, List.drop_left' hcs, List.take_left' (enc30L_length c)]
  step with decode30_enc30 (alloc.vec.Vec.deref tail) c hc (by rw [deref_val_any, htv]) as ⟨o1, w, ho1, hw⟩
  subst ho1
  simp only [WP.spec_ok]
  exact ⟨l, w, rfl, hl', hw⟩

end KeyshareCode
