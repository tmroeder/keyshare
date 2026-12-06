/-
Reading a file of the text format back: `decode` recovers the header and the
payload from any selection of the encoder's lines that keeps a header line and
enough numbered lines of each block.
-/
import CodeProofs.TextHeader
import CodeProofs.TextFile
import CodeProofs.Top

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### Equal headers compare equal -/

theorem same_loop_refl (a : Slice U8) (i : Usize) (hi : i.val ≤ a.val.length) :
    keyshare_core.text.same_loop a a i ⦃ r => r = true ⦄ := by
  unfold keyshare_core.text.same_loop
  if h : i < Slice.len a then
    simp only [h, ite_true]
    have hil : i.val < a.val.length := by simp at h; scalar_tac
    step as ⟨x, hx⟩
    step as ⟨y, hy⟩
    have : ¬ (x != y) = true := by simp [hx, hy]
    simp only [this, Bool.false_eq_true, ite_false]
    step as ⟨i4, hi4⟩
    step with same_loop_refl a i4 (by omega) as ⟨r, hr⟩
    exact hr
  else
    simp [h]
termination_by a.val.length - i.val
decreasing_by all_goals scalar_tac

theorem header_eq_refl (h : keyshare_core.text.Header) :
    keyshare_core.text.header_eq h h ⦃ r => r = true ⦄ := by
  unfold keyshare_core.text.header_eq
  simp only [ite_true]
  unfold keyshare_core.text.same
  simp only [bne_self_eq_false, Bool.false_eq_true, ite_false]
  step with same_loop_refl (alloc.vec.Vec.deref h.id) 0#usize (by simp) as ⟨b, hb⟩
  subst hb
  simp

/-! ### Finding the header -/

/-- No disagreement so far, and any header found is `h`. -/
def FoundOk (h : keyshare_core.text.Header) (f : keyshare_core.text.Found) : Prop :=
  f.disagree = false ∧ (f.header = none ∨ f.header = some h)

theorem found_one_ok (h : keyshare_core.text.Header) (f : keyshare_core.text.Found) (hf : FoundOk h f) :
    keyshare_core.text.found_one f (.Ok h) ⦃ g => FoundOk h g ∧ g.header = some h ⦄ := by
  unfold keyshare_core.text.found_one
  obtain ⟨hd, hh⟩ := hf
  rcases hh with hn | hs
  · simp only [hn]
    simp [FoundOk, hd]
  · simp only [hs, hd, Bool.false_eq_true, ite_false]
    step with header_eq_refl h as ⟨b, hb⟩
    subst hb
    simp [FoundOk, hs]

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

/-- The lines `decode` may be given: empty lines, comments, the header line
`HL`, and rendered numbered lines. -/
def InLine (h : keyshare_core.text.Header) (E : List U8) (HL : List U8) (l : List U8) : Prop :=
  l = [] ∨ l.head? = some 35#u8 ∨ l = HL ∨ ∃ i < hT h, Rendered inst hash h E i l

theorem headerL_take10 (h : keyshare_core.text.Header) (c : Nat) : (headerL h c).take 10 = KS := by
  rw [headerL_toksC]
  cases hsh : h.share
  · rw [toksC_cipher h c hsh]; simp [joinSp, kwKS, KS]
  · rw [toksC_share h c hsh]; simp [joinSp, kwKS, KS]

theorem not_header_line (l : List U8) (hl : l = [] ∨ l.head? = some 35#u8 ∨
    ∃ T i line c sp, l = lineL T i line c sp) :
    ∀ c, l.head? = some c → c.val < 97 ∧ c ≠ 75#u8 := by
  intro c hc
  rcases hl with rfl | h35 | ⟨T, i, line, cc, sp, rfl⟩
  · simp at hc
  · rw [h35] at hc; injection hc with e; subst e; simp
  · exact lineL_head T i line cc sp c hc

theorem find_loop_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header)
    (hv : keyshare_core.text.header_valid h = ok true)
    (cc : U32) (hcc : keyshare_core.text.header_check inst hash h = ok cc) (hccb : cc.val < 2 ^ 20)
    (E : List U8) (bytes : Slice U8) (lens : Slice Usize) (ls : List (List U8))
    (hb : bytes.val = ls.flatten) (hl : lens.val.map (·.val) = ls.map List.length)
    (hall : ∀ l ∈ ls, InLine inst hash h E (headerL h cc.val) l)
    (f : keyshare_core.text.Found) (start j : Usize)
    (hj : j.val ≤ ls.length) (hstart : start.val = (ls.take j.val).flatten.length)
    (hf : FoundOk h f) (hacc : headerL h cc.val ∈ ls.take j.val → f.header = some h) :
    keyshare_core.text.find_header_loop inst hash bytes lens f start j ⦃ r =>
      FoundOk h r ∧ (headerL h cc.val ∈ ls → r.header = some h) ⦄ := by
  unfold keyshare_core.text.find_header_loop
  have hll : lens.val.length = ls.length := by have := congrArg List.length hl; simpa using this
  have hbl : bytes.val.length ≤ Usize.max := by scalar_tac
  if hjl : j < Slice.len lens then
    simp only [hjl, ite_true]
    have hjl' : j.val < ls.length := by simp at hjl; omega
    step as ⟨len, hlenv⟩
    have hlen_eq : len.val = (ls[j.val]).length := by
      have := congrArg (fun l => l[j.val]?) hl
      simp only [List.getElem?_map, List.getElem?_eq_getElem hjl',
        List.getElem?_eq_getElem (show j.val < lens.val.length by omega), Option.map_some] at this
      rw [hlenv]; exact Option.some.inj this
    have hfl : (ls.take (j.val + 1)).flatten.length ≤ bytes.val.length := by
      rw [hb]
      have := congrArg (fun l => l.flatten.length) (List.take_append_drop (j.val + 1) ls)
      simp only [List.flatten_append, List.length_append] at this
      omega
    have hts := flatten_take_succ ls j.val hjl'
    step with get_line_spec bytes start len (by omega) as ⟨line, hline⟩
    have hlv : line.val = ls[j.val] := by
      rw [hline, hb, hstart, hlen_eq]; exact flatten_slice ls j.val hjl'
    have hin := hall _ (List.getElem_mem hjl')
    rw [← hlv] at hin
    by_cases hHL : line.val = headerL h cc.val
    · step with is_header_line_true (alloc.vec.Vec.deref line) (by
        rw [deref_val_any, hHL]; exact headerL_take10 h cc.val) as ⟨b, hb'⟩
      subst hb'
      simp only [ite_true]
      step with parse_header_headerL inst hash hh h hv cc hcc hccb (alloc.vec.Vec.deref line)
        (by rw [deref_val_any, hHL]) as ⟨r, hr⟩
      subst hr
      step with found_one_ok h f hf as ⟨f1, hf1, hf1h⟩
      have hst : start.val + len.val ≤ Usize.max := by omega
      step as ⟨start1, hstart1⟩
      step as ⟨j1, hj1⟩
      step with find_loop_spec hh h hv cc hcc hccb E bytes lens ls hb hl hall f1 start1 j1 (by omega)
        (by rw [hstart1, hj1, hstart, hts, hlen_eq]) hf1 (fun _ => hf1h) as ⟨r, r1, r2⟩
      exact ⟨r1, r2⟩
    · have hnot : ∀ c, (alloc.vec.Vec.deref line).val.head? = some c → c.val < 97 ∧ c ≠ 75#u8 := by
        rw [deref_val_any]
        apply not_header_line
        rcases hin with h0 | h35 | hH | ⟨i, _, iu, cc', sp', _, _, _, _, _, hr⟩
        · exact Or.inl h0
        · exact Or.inr (Or.inl h35)
        · exact absurd hH hHL
        · exact Or.inr (Or.inr ⟨_, _, _, _, _, hr⟩)
      step with is_header_line_false (alloc.vec.Vec.deref line) hnot as ⟨b, hb'⟩
      subst hb'
      simp only [Bool.false_eq_true, ite_false]
      have hst : start.val + len.val ≤ Usize.max := by omega
      step as ⟨start1, hstart1⟩
      step as ⟨j1, hj1⟩
      step with find_loop_spec hh h hv cc hcc hccb E bytes lens ls hb hl hall f start1 j1 (by omega)
        (by rw [hstart1, hj1, hstart, hts, hlen_eq]) hf (by
          intro hm
          rw [hj1, List.take_add_one, List.getElem?_eq_getElem hjl'] at hm
          rcases List.mem_append.mp hm with hm | hm
          · exact hacc hm
          · simp at hm; rw [← hlv] at hm; exact absurd hm.symm hHL) as ⟨r, r1, r2⟩
      exact ⟨r1, r2⟩
  else
    simp only [hjl, ite_false, WP.spec_ok]
    have : j.val = ls.length := by simp at hjl; omega
    refine ⟨hf, fun hm => hacc ?_⟩
    rw [this, List.take_length]; exact hm
termination_by ls.length - j.val
decreasing_by all_goals (simp_wf; have h1 : (1#usize : Usize).val = 1 := rfl; omega)

theorem find_header_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header)
    (hv : keyshare_core.text.header_valid h = ok true)
    (cc : U32) (hcc : keyshare_core.text.header_check inst hash h = ok cc) (hccb : cc.val < 2 ^ 20)
    (E : List U8) (bytes : Slice U8) (lens : Slice Usize) (ls : List (List U8))
    (hb : bytes.val = ls.flatten) (hl : lens.val.map (·.val) = ls.map List.length)
    (hall : ∀ l ∈ ls, InLine inst hash h E (headerL h cc.val) l)
    (hhdr : headerL h cc.val ∈ ls) :
    keyshare_core.text.find_header inst hash bytes lens ⦃ r => r = .Ok h ⦄ := by
  unfold keyshare_core.text.find_header
  step with find_loop_spec inst hash hh h hv cc hcc hccb E bytes lens ls hb hl hall
    { header := none, last_err := none, disagree := false } 0#usize 0#usize
    (by simp) (by simp) ⟨rfl, Or.inl rfl⟩ (by simp) as ⟨f, hfo, hfh⟩
  simp only [hfo.1, Bool.false_eq_true, ite_false, hfh hhdr]
  simp

theorem mem_fileBody (per : Nat) (R : Nat → List U8) (n : Nat) (l : List U8) (hl : l ∈ fileBody per R n) :
    l = [] ∨ ∃ i < n, l = R i := by
  unfold fileBody at hl
  simp only [List.mem_flatMap, List.mem_range, List.mem_append] at hl
  obtain ⟨i, hi, hm⟩ := hl
  rcases hm with hm | hm
  · split at hm
    · simp at hm; exact Or.inl hm
    · simp at hm
  · simp at hm; exact Or.inr ⟨i, hi, hm⟩

theorem filter_len_mono (l : List Nat) (p q : Nat → Bool) (h : ∀ x ∈ l, p x = true → q x = true) :
    (l.filter p).length ≤ (l.filter q).length := by
  induction l with
  | nil => simp
  | cons a t ih =>
    have ih' := ih (fun x hx => h x (by simp [hx]))
    simp only [List.filter_cons]
    by_cases hp : p a = true
    · simp [hp, h a (by simp) hp]; omega
    · by_cases hq : q a = true
      · simp [hp, hq]; omega
      · simp [hp, hq]; omega

theorem totalLines_lt (bytes k p : Nat) (hk : 0 < k) (hp : p ≤ 255) (hb : bytes ≤ 2 ^ 30) :
    KeyshareSpec.totalLines bytes k p < 10 ^ 11 := by
  have := total_lines_bound bytes k p hk hp
  omega

/-! ### Counting the numbered lines

Before allocating for the payload its header claims, `decode` counts the
numbered lines of the file and refuses it when they are fewer than the
payload's data lines. These show that the check never refuses a file the
round trip below accepts. -/

/-- Whether `numbered_lines` counts line `l`: it is not empty, not a comment,
and not a header line. -/
def isNum (l : List U8) : Bool := !l.isEmpty && l.head? != some 35#u8 && l.take 10 != KS

theorem lineL_isNum (T i : Nat) (line : List U8) (c : Nat) (sp : List U8) :
    isNum (lineL T i line c sp) = true := by
  have hne := lineL_ne_nil T i line c sp
  have hh := lineL_head2 T i line c sp
  obtain ⟨a, t, ht⟩ := List.exists_cons_of_ne_nil hne
  rw [ht] at hh ⊢
  have ha := hh a (by simp)
  have h35 : a ≠ 35#u8 := by
    rintro rfl; rcases ha with h | ⟨h1, _⟩
    · simp at h
    · simp at h1
  have h75 : a ≠ 75#u8 := by
    rintro rfl; rcases ha with h | ⟨_, h2⟩
    · simp at h
    · simp at h2
  simp [isNum, h35, h75, KS]

theorem is_numbered_spec (h : keyshare_core.text.Header) (E HL : List U8) (hHL : HL.take 10 = KS)
    (line : Slice U8) (hin : InLine inst hash h E HL line.val) :
    keyshare_core.text.is_numbered line ⦃ r => r = isNum line.val ⦄ := by
  unfold keyshare_core.text.is_numbered
  step as ⟨b, hb⟩
  by_cases he : line.val = []
  · have : b = true := by simpa [he, Slice.length] using hb
    subst this
    simp [isNum, he]
  · have : b = false := by simpa [he, Slice.length] using hb
    subst this
    simp only [Bool.false_eq_true, ite_false]
    obtain ⟨a, t, ht⟩ := List.exists_cons_of_ne_nil he
    have hl0 : 0 < line.val.length := by rw [ht]; simp
    step as ⟨x, hx⟩
    have hxa : x = a := by rw [hx]; simp [ht]
    subst hxa
    by_cases h35 : x = 35#u8
    · simp [h35, isNum, ht]
    · simp only [h35, ite_false]
      rcases hin with h0 | hc | hH | ⟨i, _, iu, cc', sp', _, _, _, _, _, hr⟩
      · exact absurd h0 he
      · rw [ht] at hc; simp at hc; exact absurd hc h35
      · step with is_header_line_true line (by rw [hH, hHL]) as ⟨r, hr⟩
        subst hr
        simp [isNum, hH, hHL]
      · have hnot : ∀ c, line.val.head? = some c → c.val < 97 ∧ c ≠ 75#u8 :=
          not_header_line line.val (Or.inr (Or.inr ⟨_, _, _, _, _, hr⟩))
        step with is_header_line_false line hnot as ⟨r, hr'⟩
        subst hr'
        simp [hr, lineL_isNum]

theorem numbered_loop_spec (h : keyshare_core.text.Header) (E HL : List U8) (hHL : HL.take 10 = KS)
    (bytes : Slice U8) (lens : Slice Usize) (ls : List (List U8))
    (hb : bytes.val = ls.flatten) (hl : lens.val.map (·.val) = ls.map List.length)
    (hall : ∀ l ∈ ls, InLine inst hash h E HL l)
    (n start j : Usize)
    (hj : j.val ≤ ls.length) (hstart : start.val = (ls.take j.val).flatten.length)
    (hn : n.val = ((ls.take j.val).filter isNum).length) :
    keyshare_core.text.numbered_lines_loop bytes lens n start j ⦃ r =>
      r.val = (ls.filter isNum).length ⦄ := by
  unfold keyshare_core.text.numbered_lines_loop
  have hll : lens.val.length = ls.length := by have := congrArg List.length hl; simpa using this
  have hbl : bytes.val.length ≤ Usize.max := by scalar_tac
  have hlmax : ls.length ≤ Usize.max := by rw [← hll]; scalar_tac
  if hjl : j < Slice.len lens then
    simp only [hjl, ite_true]
    have hjl' : j.val < ls.length := by simp at hjl; omega
    step as ⟨len, hlenv⟩
    have hlen_eq : len.val = (ls[j.val]).length := by
      have := congrArg (fun l => l[j.val]?) hl
      simp only [List.getElem?_map, List.getElem?_eq_getElem hjl',
        List.getElem?_eq_getElem (show j.val < lens.val.length by omega), Option.map_some] at this
      rw [hlenv]; exact Option.some.inj this
    have hfl : (ls.take (j.val + 1)).flatten.length ≤ bytes.val.length := by
      rw [hb]
      have := congrArg (fun l => l.flatten.length) (List.take_append_drop (j.val + 1) ls)
      simp only [List.flatten_append, List.length_append] at this
      omega
    have hts := flatten_take_succ ls j.val hjl'
    step with get_line_spec bytes start len (by omega) as ⟨line, hline⟩
    have hlv : line.val = ls[j.val] := by
      rw [hline, hb, hstart, hlen_eq]; exact flatten_slice ls j.val hjl'
    have hin := hall _ (List.getElem_mem hjl')
    rw [← hlv] at hin
    step with is_numbered_spec inst hash h E HL hHL (alloc.vec.Vec.deref line)
      (by rw [deref_val_any]; exact hin) as ⟨b, hb'⟩
    subst hb'
    have htake : ((ls.take (j.val + 1)).filter isNum).length =
        ((ls.take j.val).filter isNum).length + (if isNum line.val then 1 else 0) := by
      rw [List.take_add_one, List.getElem?_eq_getElem hjl', Option.toList_some, List.filter_append,
        List.length_append, ← hlv]
      simp only [List.filter_cons, List.filter_nil]
      split <;> simp
    have hnle : ((ls.take j.val).filter isNum).length ≤ j.val :=
      le_trans (List.length_filter_le _ _) (by simp)
    have hst : start.val + len.val ≤ Usize.max := by omega
    rw [deref_val_any]
    by_cases hnum : isNum line.val = true
    · simp only [hnum, ite_true]
      step as ⟨n1, hn1⟩
      step as ⟨start1, hstart1⟩
      step as ⟨j1, hj1⟩
      step with numbered_loop_spec h E HL hHL bytes lens ls hb hl hall n1 start1 j1 (by omega)
        (by rw [hstart1, hj1, hstart, hts, hlen_eq]) (by rw [hj1, htake, hn1, hn, hnum]; simp)
        as ⟨r, hr⟩
      exact hr
    · simp only [hnum, Bool.false_eq_true, ite_false]
      step as ⟨start1, hstart1⟩
      step as ⟨j1, hj1⟩
      step with numbered_loop_spec h E HL hHL bytes lens ls hb hl hall n start1 j1 (by omega)
        (by rw [hstart1, hj1, hstart, hts, hlen_eq]) (by rw [hj1, htake, hn]; simp [hnum])
        as ⟨r, hr⟩
      exact hr
  else
    simp only [hjl, ite_false, WP.spec_ok]
    have : j.val = ls.length := by simp at hjl; omega
    rw [hn, this, List.take_length]
termination_by ls.length - j.val
decreasing_by all_goals (simp_wf; have h1 : (1#usize : Usize).val = 1 := rfl; omega)

open KeyshareSpec (numBlocks dataLines blockData countInBlock totalLines keptIn numberedAt)

theorem sum_le_sum_range (f g : Nat → Nat) (n : Nat) (h : ∀ b < n, f b ≤ g b) :
    ((List.range n).map f).sum ≤ ((List.range n).map g).sum := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [List.range_succ, List.map_append, List.map_append, List.sum_append, List.sum_append]
    have := ih (fun b hb => h b (by omega))
    have := h n (by omega)
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
    omega

/-- The lines of the first `B` blocks for which `g` holds number the sum of
`countInBlock g` over those blocks. -/
theorem count_blocks (bytes k p : Nat) (hk : 0 < k) (g : Nat → Bool) :
    ∀ B, B ≤ numBlocks bytes k →
      ((List.range (min (B * k) (dataLines bytes) + B * p)).filter g).length =
        ((List.range B).map (fun b => countInBlock g bytes k p b)).sum := by
  intro B hB
  induction B with
  | zero => simp
  | succ B ih =>
    have hs := block_start_lt bytes k B hk (by omega)
    have e1 : min (B * k) (dataLines bytes) + B * p = B * (k + p) := by
      rw [Nat.mul_add]; omega
    have e2 : min ((B + 1) * k) (dataLines bytes) + (B + 1) * p =
        B * (k + p) + (blockData bytes k B + p) := by
      unfold blockData; rw [Nat.add_mul, Nat.add_mul, Nat.mul_add]; omega
    rw [e2, List.range_add, List.filter_append, List.length_append, List.filter_map,
      List.length_map, ← e1, ih (by omega), List.range_succ, List.map_append, List.sum_append]
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, Nat.add_zero, countInBlock]
    rw [e1]
    rfl

/-- **Enough numbered lines.** If `input` keeps enough numbered lines of each
block of a file (whose numbered lines `R i` are distinct and are counted by
`isNum`), it has at least as many numbered lines as the payload has data
lines. -/
theorem enough_numbered (bytes k p : Nat) (hk : 0 < k) (HL : List U8) (R : Nat → List U8)
    (hR : ∀ i j, i < totalLines bytes k p → j < totalLines bytes k p → R i = R j → i = j)
    (hRn : ∀ i, isNum (R i) = true) (input : List (List U8))
    (hkeep : ∀ b < numBlocks bytes k, blockData bytes k b ≤
        keptIn (fileLines HL (totalLines bytes k p) (k + p) R) input bytes k p b) :
    dataLines bytes ≤ (input.filter isNum).length := by
  let out := fileLines HL (totalLines bytes k p) (k + p) R
  let g : Nat → Bool := fun i => decide (out.getD (numberedAt k p i) [] ∈ input)
  let J := (List.range (totalLines bytes k p)).filter g
  have hJ : dataLines bytes ≤ J.length := by
    have hc := count_blocks bytes k p hk g (numBlocks bytes k) le_rfl
    have hcov := blocks_cover bytes k hk
    have e : min (numBlocks bytes k * k) (dataLines bytes) + numBlocks bytes k * p =
        totalLines bytes k p := by
      unfold totalLines; omega
    rw [e] at hc
    have hs := sum_le_sum_range (blockData bytes k) (fun b => countInBlock g bytes k p b)
      (numBlocks bytes k) hkeep
    have hd := sum_blockData bytes k hk (numBlocks bytes k) le_rfl
    show dataLines bytes ≤ ((List.range (totalLines bytes k p)).filter g).length
    omega
  have hJnd : J.Nodup := List.nodup_range.filter _
  have hmap : (J.map R).Nodup := by
    apply List.Nodup.map_on _ hJnd
    intro i hi j hj e
    exact hR i j (List.mem_range.mp (List.mem_filter.mp hi).1)
      (List.mem_range.mp (List.mem_filter.mp hj).1) e
  have hsub : J.map R ⊆ input.filter isNum := by
    intro l hl
    obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hl
    have hiT : i < totalLines bytes k p := List.mem_range.mp (List.mem_filter.mp hi).1
    have hg : g i = true := (List.mem_filter.mp hi).2
    have hout : out.getD (numberedAt k p i) [] = R i := by
      unfold numberedAt; exact fileLines_get _ _ _ (by omega) _ _ hiT
    simp only [g, hout, decide_eq_true_eq] at hg
    exact List.mem_filter.mpr ⟨hg, hRn i⟩
  calc dataLines bytes ≤ J.length := hJ
    _ = (J.map R).length := (List.length_map _).symm
    _ ≤ (input.filter isNum).length := (List.subperm_of_subset hmap hsub).length_le

/-- **A rendered header line parses back to the header.** -/
theorem header_round_trip_proof (hh : KeyshareSpec.HashOk inst hash) (h : keyshare_core.text.Header)
    (hv : keyshare_core.text.header_valid h = ok true) :
    keyshare_core.text.render_header inst hash h ⦃ r =>
      keyshare_core.text.parse_header inst hash (alloc.vec.Vec.deref r) ⦃ res => res = .Ok h ⦄ ⦄ := by
  have hh' : HashOk inst hash := hh
  have F := header_valid_true h hv
  have hsm : HdrSmall h := ⟨F.id_len, by have := F.bytes_le; omega, by have := F.k_le; omega,
    by have := F.p_le; omega⟩
  apply WP.spec_mono (render_header_spec inst hash hh' h hsm)
  rintro r ⟨c, hc, hcb, hr, _⟩
  exact parse_header_headerL inst hash hh' h hv c hc hcb _ (by rw [deref_val_any, hr])

/-- **Round trip of the text format.** -/
theorem text_round_trip_proof (hh : KeyshareSpec.HashOk inst hash) (h : keyshare_core.text.Header)
    (payload : Slice U8) (hv : keyshare_core.text.header_valid h = ok true)
    (hpl : payload.length = h.bytes.val) (hsize : 1280 * (h.bytes.val + 20) + 400 ≤ Usize.max) :
    keyshare_core.text.encode inst hash h payload ⦃ r => ∃ (bytes : alloc.vec.Vec U8) (lens : alloc.vec.Vec Usize) (out : List (List U8)),
      r = some (bytes, lens) ∧ bytes.val = out.flatten ∧ lens.val.map (·.val) = out.map List.length ∧
      ∀ (input : List (List U8)) (inB : Slice U8) (inL : Slice Usize),
        inB.val = input.flatten → inL.val.map (·.val) = input.map List.length →
        2 * inB.length + 2 ≤ Usize.max →
        (∀ l ∈ input, l = [] ∨ l.head? = some 35#u8 ∨ l ∈ out) →
        out.getD 0 [] ∈ input →
        (∀ b < KeyshareSpec.numBlocks h.bytes.val h.k.val,
          KeyshareSpec.blockData h.bytes.val h.k.val b ≤
            KeyshareSpec.keptIn out input h.bytes.val h.k.val h.p.val b) →
        keyshare_core.text.decode inst hash inB inL ⦃ res =>
          ∃ d, res = .Ok d ∧ d.header = h ∧ d.fec.payload.val = payload.val ⦄ ⦄ := by
  have hh' : HashOk inst hash := hh
  have F := header_valid_true h hv
  have hk := F.k_pos
  have hkp : h.k.val + h.p.val ≤ 255 := by have := F.p_le; have := F.k_le; omega
  have hsm : HdrSmall h := ⟨F.id_len, by have := F.bytes_le; omega, by have := F.k_le; omega,
    by have := F.p_le; omega⟩
  have hT1 : hT h < 10 ^ 11 := totalLines_lt _ _ _ hk (by omega) F.bytes_le
  have hTb := total_lines_bound h.bytes.val h.k.val h.p.val hk (by omega)
  have hbig : 100 * hT h + 400 ≤ Usize.max := by unfold hT; omega
  have hsz : 256 * (h.bytes.val + 20) ≤ Usize.max := by omega
  obtain ⟨cc, hcc, hccb⟩ := spec_ok (header_check_spec inst hash hh' h hsm)
  have hrh : keyshare_core.text.render_header inst hash h ⦃ r => r.val = headerL h cc.val ⦄ := by
    apply WP.spec_mono (render_header_spec inst hash hh' h hsm)
    rintro r ⟨c', hc', _, hr, _⟩
    rw [hcc] at hc'
    have e : cc = c' := by simpa using hc'
    rw [hr, e]
  have hHL := headerL_length inst hash hh' h hsm cc hcc
  have hpl' : payload.val.length = h.bytes.val := by simpa [Slice.length] using hpl
  apply WP.spec_mono (text_encode_spec inst hash hh' h payload (headerL h cc.val) hv F.id_len F.bytes_pos hk
    hkp hpl' hsz hT1 hbig hrh hHL)
  rintro r ⟨bytes, lens, el, rfl, hfe, hell, hbv, hlv, hrend⟩
  refine ⟨bytes, lens, _, rfl, hbv, hlv, ?_⟩
  intro input inB inL hb hl hsz2 hall hhdr hkeep
  -- the FEC round trip for the encoded lines `el`
  obtain ⟨o, ho, hfec⟩ := spec_ok (fec_round_trip_proof payload h.k h.p ⟨by rw [hpl]; exact F.bytes_pos, hk, hkp⟩ (by rw [hpl]; exact hsz))
  rw [hfe] at ho
  have ho' : o = some el := by simpa using ho.symm
  subst ho'
  obtain ⟨lines, hlines, _, hfec⟩ := hfec
  have : lines = el := by simpa using hlines.symm
  subst this
  set out := fileLines (headerL h cc.val) (hT h) (h.k.val + h.p.val) (RL inst hash h lines.val) with hout
  have hper : 0 < h.k.val + h.p.val := by omega
  have hinl : ∀ l ∈ input, InLine inst hash h lines.val (headerL h cc.val) l := by
    intro l hl'
    rcases hall l hl' with h0 | h35 | hm
    · exact Or.inl h0
    · exact Or.inr (Or.inl h35)
    · rw [hout] at hm
      unfold fileLines at hm
      simp only [List.mem_append, List.mem_singleton] at hm
      rcases hm with (hm | hm) | hm
      · exact Or.inr (Or.inr (Or.inl hm))
      · rcases mem_fileBody _ _ _ l hm with h0 | ⟨i, hi, rfl⟩
        · exact Or.inl h0
        · exact Or.inr (Or.inr (Or.inr ⟨i, hi, hrend i hi⟩))
      · exact Or.inr (Or.inr (Or.inl hm))
  have hhdr' : headerL h cc.val ∈ input := by
    have : out.getD 0 [] = headerL h cc.val := by rw [hout]; simp [fileLines]
    rw [← this]; exact hhdr
  unfold keyshare_core.text.decode
  step with find_header_spec inst hash hh' h hv cc hcc hccb lines.val inB inL input hb hl hinl hhdr'
    as ⟨fr, hfr⟩
  subst hfr
  simp only
  -- The file has enough numbered lines, so the early check passes.
  step with data_lines_spec h.bytes (by omega) as ⟨need, hneed⟩
  have hHL10 : (headerL h cc.val).take 10 = KS := headerL_take10 h cc.val
  step with numbered_loop_spec inst hash h lines.val (headerL h cc.val) hHL10 inB inL input hb hl hinl
    0#usize 0#usize 0#usize (by simp) (by simp) (by simp) as ⟨have_, hhave⟩
  have henough : dataLines h.bytes.val ≤ (input.filter isNum).length := by
    apply enough_numbered h.bytes.val h.k.val h.p.val hk (headerL h cc.val) (RL inst hash h lines.val)
    · intro i j hi hj e
      exact rendered_inj inst hash h lines.val i j _ (hrend i hi) (e ▸ hrend j hj)
    · intro i; exact lineL_isNum _ _ _ _ _
    · exact hkeep
  have hnotlt : ¬ have_ < need := by
    intro hlt
    have : have_.val < need.val := hlt
    omega
  simp only [hnotlt, ite_false]
  step with collector_spec h hk (by omega) hsz as ⟨c, hc1, hc2, hc3, hc4⟩
  have hinv := collector_inv h lines.val c ⟨hc1, hc2, hc3, hc4⟩
  have hallowed : ∀ l ∈ input, Allowed inst hash h lines.val l := by
    intro l hl'
    rcases hinl l hl' with h0 | h35 | hH | hr
    · exact Or.inl h0
    · exact Or.inr (Or.inl h35)
    · exact Or.inr (Or.inr (Or.inl (by rw [hH]; exact headerL_take10 h cc.val)))
    · exact Or.inr (Or.inr (Or.inr hr))
  step with offer_all_spec inst hash h lines.val c inB inL input hb hl hallowed hT1 hsz2 hinv
    as ⟨c1, hinv1, hpres⟩
  obtain ⟨hhd, hpl1, hll1, hok⟩ := hinv1
  unfold keyshare_core.text.finish
  rw [hhd]
  have hlen : h.bytes = Slice.len payload := UScalar.eq_of_val_eq (by simp [hpl])
  rw [hlen]
  have hpl2 : payload.length = h.bytes.val := hpl
  step with hfec (alloc.vec.Vec.deref c1.lines) (alloc.vec.Vec.deref c1.present)
    (by simp [Slice.length, deref_val_any, hll1, hpl2])
    (by simp [Slice.length, deref_val_any, hpl1, hpl2])
    (by
      intro i hi hp
      rw [deref_val_any] at hp ⊢
      exact hok i (by rw [hpl2] at hi; exact hi) hp)
    (by
      intro b hb'
      rw [hpl2] at hb' ⊢
      refine le_trans (hkeep b hb') ?_
      unfold KeyshareSpec.keptIn KeyshareSpec.readIn KeyshareSpec.countInBlock
      apply filter_len_mono
      intro q hq hin
      simp only [List.mem_range] at hq
      simp only [decide_eq_true_eq] at hin
      have hiT : b * (h.k.val + h.p.val) + q < hT h := by
        have := block_lines_le h.bytes.val h.k.val h.p.val (b) hk hb'
        unfold hT; omega
      rw [deref_val_any]
      have hR : Rendered inst hash h lines.val (b * (h.k.val + h.p.val) + q)
          (out.getD (KeyshareSpec.numberedAt h.k.val h.p.val (b * (h.k.val + h.p.val) + q)) []) := by
        rw [KeyshareSpec.numberedAt, hout, fileLines_get _ _ _ hper _ _ hiT]
        exact hrend _ hiT
      exact hpres _ hiT _ hin hR)
    as ⟨res, d, hres, hd, _⟩
  subst hres
  simp only [WP.spec_ok]
  exact ⟨_, rfl, rfl, hd⟩

end

end KeyshareCode
