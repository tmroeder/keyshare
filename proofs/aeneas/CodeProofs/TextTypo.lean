/-
  Typos within a line: `rebuild_line` (the code within each line, through
  `linecode.rebuild`) never gives a wrong line when the typed characters
  differ from the printed ones in at most (spare symbols typed) / 2 symbols.
  A symbol is a pair of characters.
-/
import CodeProofs.TextLine
import CodeProofs.TextHeader
import KeyshareSpec.Defs

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### Characters as symbols -/

/-- Consecutive pairs (a trailing odd element is dropped). -/
def pairs {α : Type} : List α → List (α × α)
  | a :: b :: t => (a, b) :: pairs t
  | _ => []

theorem pairs_length {α : Type} : ∀ l : List α, (pairs l).length = l.length / 2
  | [] => by simp [pairs]
  | [_] => by simp [pairs]
  | a :: b :: t => by simp [pairs, pairs_length t]; omega

theorem pairs_append {α : Type} : ∀ (a b : List α), a.length % 2 = 0 → pairs (a ++ b) = pairs a ++ pairs b
  | [], _, _ => rfl
  | [_], _, h => by simp at h
  | x :: y :: t, b, h => by
    simp only [List.cons_append, pairs, List.cons_append, List.cons.injEq, true_and]
    exact pairs_append t b (by simp at h; omega)

/-- The 5-bit value of an alphabet character. -/
def idx (c : U8) : Nat := alphaL.idxOf c

theorem idx_chr (d : Nat) : idx (chr d) = d % 32 := by
  have key : ∀ e : Fin 32, alphaL.idxOf (alphaL.getD e.val 0#u8) = e.val := by decide
  have := key ⟨d % 32, Nat.mod_lt _ (by norm_num)⟩
  simpa [idx, chr] using this

/-- The symbol of a pair of characters. -/
def cpSym (q : U8 × U8) : Nat := 32 * idx q.1 + idx q.2

/-- The two characters of a symbol value. -/
def symCharsN (n : Nat) : List U8 := [chr (n / 32), chr n]

theorem symChars_eq (s : U16) : symChars s = symCharsN s.val := rfl

theorem chr_eq {a b : Nat} (h : a % 32 = b % 32) : chr a = chr b := by
  rw [← chr_mod a, h, chr_mod]

theorem symCharsN_mod (n : Nat) : symCharsN (n % 1024) = symCharsN n := by
  unfold symCharsN
  rw [chr_eq (show n % 1024 / 32 % 32 = n / 32 % 32 by omega), chr_eq (show n % 1024 % 32 = n % 32 by omega)]

theorem cpSym_chr (a b : Nat) : cpSym (chr a, chr b) = 32 * (a % 32) + b % 32 := by
  simp [cpSym, idx_chr]

theorem cpSym_symChars (n : Nat) : cpSym (chr (n / 32), chr n) = n % 1024 := by
  rw [cpSym_chr]; omega

theorem cpSym_lt (a b : U8) (ha : ∃ d, a = chr d) (hb : ∃ d, b = chr d) : cpSym (a, b) < 1024 := by
  obtain ⟨d, rfl⟩ := ha; obtain ⟨e, rfl⟩ := hb
  rw [cpSym_chr]; omega

theorem symCharsN_cpSym (a b : U8) (ha : ∃ d, a = chr d) (hb : ∃ d, b = chr d) :
    symCharsN (cpSym (a, b)) = [a, b] := by
  obtain ⟨d, rfl⟩ := ha; obtain ⟨e, rfl⟩ := hb
  rw [cpSym_chr]; unfold symCharsN
  rw [chr_eq (show (32 * (d % 32) + e % 32) / 32 % 32 = d % 32 by omega),
    chr_eq (show (32 * (d % 32) + e % 32) % 32 = e % 32 by omega)]

/-- An alphabet list, read as symbols and written back, is itself (up to an
odd last character). -/
theorem flat_pairs (cs : List U8) (hc : AllChr cs) :
    ((pairs cs).map (fun q => symCharsN (cpSym q))).flatten = cs.take (2 * (cs.length / 2)) := by
  induction cs using pairs.induct with
  | case1 a b t ih =>
    have ha := hc a (by simp); have hb := hc b (by simp)
    have ht : AllChr t := fun x hx => hc x (by simp [hx])
    simp only [pairs, List.map_cons, List.flatten_cons, symCharsN_cpSym a b ha hb, ih ht,
      List.length_cons]
    rw [show 2 * ((t.length + 1 + 1) / 2) = 2 * (t.length / 2) + 2 by omega]
    simp
  | case2 l h =>
    cases l with
    | nil => simp [pairs]
    | cons a t =>
      cases t with
      | nil => simp [pairs]
      | cons b t => exact absurd rfl (h a b t)

theorem toGF10_eq_pt (s : U16) : toGF10 s = pt s.val := by
  ext1
  apply UInt16.toNat_inj.mp
  rw [pt_val, toGF10_val]
  have : (ofU16 s).toNat = s.val := rfl
  simp [this, Nat.and_two_pow_sub_one_eq_mod _ 10]

theorem pt_mod (n : Nat) : pt (n % 1024) = pt n := by
  ext1; apply UInt16.toNat_inj.mp; rw [pt_val, pt_val]; omega

theorem pt_eq_mod {a b : Nat} (h : pt a = pt b) : a % 1024 = b % 1024 := by
  have := congrArg (fun g : GF10 => g.val.toNat) h
  simpa only [pt_val] using this

/-! ### `char_values` and `symbols_of`, value by value -/

theorem char_values_idx_loop (chars : Slice U8) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ chars.val.length) (hc : AllChr chars.val)
    (hv : v.val.map (·.val) = (chars.val.take i.val).map idx)
    (hmax : chars.val.length ≤ Usize.max) :
    keyshare_core.text.char_values_loop chars v i ⦃ r => ∃ w : alloc.vec.Vec U8, r = some w ∧
      w.val.map (·.val) = chars.val.map idx ⦄ := by
  unfold keyshare_core.text.char_values_loop
  if h : i < Slice.len chars then
    simp only [h, ite_true]
    have hil : i.val < chars.val.length := by simp at h; scalar_tac
    step as ⟨c, hcv⟩
    obtain ⟨d, hd⟩ := hc c (by rw [hcv]; exact List.getElem_mem _)
    have hidx : idx c = d % 32 := by rw [hd, idx_chr]
    rw [hd, ← chr_mod]
    step with b32_value_chr (d % 32) (Nat.mod_lt _ (by norm_num)) as ⟨o, x, ho, hx⟩
    subst ho
    simp only
    have hvl : v.val.length = i.val := by
      have := congrArg List.length hv; simp at this; omega
    have : v.val.length < Usize.max := by omega
    step as ⟨v1, hv1⟩
    step as ⟨i3, hi3⟩
    step with char_values_idx_loop chars v1 i3 (by omega) hc (by
      rw [hv1, hi3, List.take_succ_eq_append_getElem hil]
      simp [hv, ← hcv, hidx, hx]) hmax as ⟨r, w, hr, hw⟩
    exact ⟨w, hr, hw⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : chars.val.length ≤ i.val := by simp at h; scalar_tac
    refine ⟨v, rfl, ?_⟩
    rw [hv, List.take_of_length_le this]
termination_by chars.val.length - i.val
decreasing_by all_goals scalar_tac

theorem char_values_idx (chars : Slice U8) (hc : AllChr chars.val) :
    keyshare_core.text.char_values chars ⦃ r => ∃ w : alloc.vec.Vec U8, r = some w ∧
      w.val.map (·.val) = chars.val.map idx ⦄ := by
  unfold keyshare_core.text.char_values
  exact char_values_idx_loop chars (alloc.vec.Vec.new U8) 0#usize (by simp) hc (by simp) (by scalar_tac)

/-- The symbols of consecutive pairs of 5-bit values. -/
def symsN : List U8 → List Nat
  | a :: b :: t => (32 * (a.val % 32) + b.val % 32) :: symsN t
  | _ => []

theorem symsN_drop (l : List U8) (i : Nat) (h : i + 1 < l.length) :
    symsN (l.drop i) = (32 * (l[i].val % 32) + l[i + 1].val % 32) :: symsN (l.drop (i + 2)) := by
  rw [List.drop_eq_getElem_cons (by omega), List.drop_eq_getElem_cons (by omega)]
  simp [symsN, Nat.add_assoc]

theorem symsN_short (l : List U8) (h : l.length ≤ 1) : symsN l = [] := by
  match l, h with
  | [], _ => rfl
  | [_], _ => rfl

theorem or_shift5 (x y : Nat) (hx : x < 32) (hy : y < 32) : (x <<< 5) ||| y = 32 * x + y := by
  rw [← Nat.shiftLeft_add_eq_or_of_lt (by norm_num; omega)]
  simp [Nat.shiftLeft_eq]; omega

theorem symbols_of_vals_loop (vals : Slice U8) (syms : alloc.vec.Vec U16) (i : Usize)
    (hl : vals.val.length + 2 ≤ Usize.max) (hi : i.val ≤ vals.val.length)
    (hs : syms.val.length + (vals.val.length - i.val) / 2 ≤ Usize.max) :
    keyshare_core.text.symbols_of_loop vals syms i ⦃ r =>
      r.val.map (·.val) = syms.val.map (·.val) ++ symsN (vals.val.drop i.val) ⦄ := by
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
    step with symbols_of_vals_loop vals syms1 i3 hl (by omega) (by rw [hsyms1]; simp; omega) as ⟨r, hr⟩
    have hsv : s.val = 32 * (vals.val[i.val].val % 32) + vals.val[i.val + 1].val % 32 := by
      have e2 : a2.val = vals.val[i.val].val % 32 := by
        rw [ha2]; simp only [UScalar.val_and, ha1, UScalar.cast_val_eq]; simp [and31, ha]
      have e3 : b2.val = vals.val[i.val + 1].val % 32 := by
        rw [hb2]; simp only [UScalar.val_and, hb1, UScalar.cast_val_eq]
        simp [and31, hb, hi1]
      have e4 : a3.val = a2.val <<< 5 := by
        have hU : (U16.size : Nat) = 65536 := by scalar_tac
        rw [ha3]; simp [Nat.shiftLeft_eq]; rw [e2, hU]; omega
      rw [hs']; simp only [UScalar.val_or, e4, e3, e2]
      exact or_shift5 _ _ (Nat.mod_lt _ (by norm_num)) (Nat.mod_lt _ (by norm_num))
    rw [hr, hsyms1, hi3, symsN_drop vals.val i.val (by omega)]
    simp [hsv]
  · simp only [h, ite_false, WP.spec_ok]
    have : vals.val.length ≤ i1.val := by simp at h; scalar_tac
    rw [symsN_short _ (by simp; omega)]; simp
termination_by vals.val.length - i.val
decreasing_by all_goals scalar_tac

theorem symbols_of_vals (vals : Slice U8) (hl : vals.val.length + 2 ≤ Usize.max) :
    keyshare_core.text.symbols_of vals ⦃ r => r.val.map (·.val) = symsN vals.val ⦄ := by
  unfold keyshare_core.text.symbols_of
  step with symbols_of_vals_loop vals (alloc.vec.Vec.new U16) 0#usize hl (by simp) (by simp; omega)
    as ⟨r, hr⟩
  simpa using hr

/-- Typed alphabet characters, read as values, give the symbols of their pairs. -/
theorem symsN_idx (cs : List U8) (hc : AllChr cs) (vals : List U8) (hv : vals.map (·.val) = cs.map idx) :
    symsN vals = (pairs cs).map cpSym := by
  induction cs using pairs.induct generalizing vals with
  | case1 a b t ih =>
    match vals, hv with
    | [], hv => simp at hv
    | [_], hv => simp at hv
    | x :: y :: u, hv =>
      simp only [List.map_cons, List.cons.injEq] at hv
      obtain ⟨hx, hy, hu⟩ := hv
      have ht : AllChr t := fun z hz => hc z (by simp [hz])
      obtain ⟨d, hd⟩ := hc a (by simp); obtain ⟨e, he⟩ := hc b (by simp)
      simp only [symsN, pairs, List.map_cons, ih ht u hu, cpSym, hx, hy, hd, he, idx_chr]
      simp
  | case2 l h =>
    have hl : l.length ≤ 1 := by
      match l with
      | [] => simp
      | [_] => simp
      | a :: b :: t => exact absurd rfl (h a b t)
    have : vals.length ≤ 1 := by have := congrArg List.length hv; simp at this; omega
    rw [symsN_short _ this]
    match l, hl with
    | [], _ => rfl
    | [_], _ => rfl

/-! ### A line's symbols -/

theorem pairs_flat_symChars : ∀ l : List U16,
    pairs (l.flatMap symChars) = l.map (fun s => (chr (s.val / 32), chr s.val))
  | [] => by simp [pairs]
  | s :: t => by simp [List.flatMap_cons, symChars, pairs, pairs_flat_symChars t]

theorem getD_of_map {l : List U16} {q : List (U8 × U8)} (h : l.map (·.val) = q.map cpSym) (i : Nat)
    (hi : i < q.length) : (l.getD i 0#u16).val = cpSym (q.getD i (0#u8, 0#u8)) := by
  have hl : l.length = q.length := by simpa using congrArg List.length h
  have e := congrArg (fun m => m[i]?) h
  simp only [List.getElem?_map, List.getElem?_eq_getElem hi, List.getElem?_eq_getElem (hl ▸ hi),
    Option.map_some, Option.some.injEq] at e
  rw [List.getD_eq_getElem _ _ (by omega), List.getD_eq_getElem _ _ hi]
  exact e

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

/-- **A line's code**: any polynomial (at most 19 coefficients) through the
symbols of the line's 38 characters at 0..18 gives the symbols of its spare
characters at 19..30. -/
theorem line_chars_code (hh : HashOk inst hash) (h : keyshare_core.text.Header) (index : Usize)
    (line : Slice U8) (hl : line.val.length = 20) (hid : h.id.val.length ≤ 100) :
    keyshare_core.text.line_chars inst hash h index line ⦃ p =>
      ∃ c : U32, keyshare_core.text.line_check inst hash h index line = ok c ∧ c.val < 2 ^ 30 ∧
        p.1.val = b32L line.val ++ enc30L c.val ∧ (pairs p.2.val).length = 12 ∧
        ∀ f : List GF10, f.length ≤ 19 →
          (∀ j < 19, horner f (pt j) = pt (cpSym ((pairs p.1.val).getD j (0#u8, 0#u8)))) →
          ∀ j < 12, pt (cpSym ((pairs p.2.val).getD j (0#u8, 0#u8))) = horner f (pt (19 + j)) ⦄ := by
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
  step with char_values_idx (alloc.vec.Vec.deref chars1) (by rw [deref_val_any]; exact hall)
    as ⟨o, w, ho, hw⟩
  subst ho
  simp only
  rw [deref_val_any] at hw
  have hwl : w.val.length = 38 := by simpa [hc1l] using congrArg List.length hw
  step with symbols_of_vals (alloc.vec.Vec.deref w) (by rw [deref_val_any, hwl]; scalar_tac) as ⟨syms, hsyms⟩
  rw [deref_val_any, symsN_idx chars1.val hall w.val hw] at hsyms
  have hpl : (pairs chars1.val).length = 19 := by rw [pairs_length, hc1l]
  have hsl : syms.val.length = 19 := by simpa [hpl] using congrArg List.length hsyms
  step with linecode_spares_spec (alloc.vec.Vec.deref syms) (by simp [Slice.length, deref_val_any, hsl])
    as ⟨sp, hspl, hspv⟩
  step with symbol_chars_spec (alloc.vec.Vec.deref sp) (by rw [deref_val_any, hspl]; scalar_tac)
    as ⟨spare, hspare⟩
  rw [deref_val_any] at hspare
  have hpsp : pairs spare.val = sp.val.map (fun s => (chr (s.val / 32), chr s.val)) := by
    rw [hspare, pairs_flat_symChars]
  refine ⟨hcv, hc1v, by rw [hpsp]; simp [hspl], ?_⟩
  intro f hf hfp j hj
  have hjl : j < sp.val.length := by rw [hspl]; exact hj
  rw [hpsp, List.getD_eq_getElem _ _ (by simpa using hjl)]
  simp only [List.getElem_map]
  rw [cpSym_symChars, pt_mod, ← toGF10_eq_pt, ← List.getD_eq_getElem _ 0#u16 hjl]
  have := hspv f hf (fun i hi => by
    rw [hfp i hi, deref_val_any, toGF10_eq_pt, getD_of_map hsyms i (by rw [hpl]; exact hi)]) j hj
  simpa only [deref_val_any] using this

end

/-- The number of symbols (pairs of characters) of the typed `t` that differ
from those of the printed `F`. -/
def symErrs (F t : List U8) : Nat := ((pairs t).zip (pairs F)).countP (fun q => q.1 != q.2)

theorem disag_le (f : List GF10) : ∀ (A B : List (U8 × U8)) (s : Nat),
    (∀ j < B.length, horner f (pt (s + j)) = pt (cpSym (B.getD j (0#u8, 0#u8)))) →
    A.length ≤ B.length →
    disagreements f (((List.range' s A.length).map pt).zip (A.map (fun q => pt (cpSym q)))) ≤
      (A.zip B).countP (fun q => q.1 != q.2)
  | [], _, _, _, _ => by simp [disagreements]
  | _ :: _, [], _, _, h => by simp at h
  | a :: A, b :: B, s, hB, hl => by
    have ih := disag_le f A B (s + 1) (fun j hj => by
      have := hB (j + 1) (by simp; omega)
      simpa [Nat.add_assoc, Nat.add_comm 1 j] using this) (by simp at hl; omega)
    have h0 := hB 0 (by simp)
    simp only [Nat.add_zero, List.getD_cons_zero] at h0
    simp only [disagreements] at ih ⊢
    simp only [List.length_cons, List.range'_succ, List.map_cons, List.zip_cons_cons,
      List.filter_cons, List.countP_cons]
    by_cases hab : a = b
    · subst hab
      simp [h0, ih]
    · have : (a != b) = true := by simpa using hab
      split <;> simp <;> omega

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

/-- **Typos within a line**: if the typed characters `t` of line `index`
(its first 38 to 62 characters, as printed by `line_chars`) differ from the
printed ones in at most (spare symbols typed) / 2 symbols, `rebuild_line`
either fails or gives back the line's bytes and check. -/
theorem rebuild_line_sound (hh : HashOk inst hash) (h : keyshare_core.text.Header) (index : Usize)
    (line : Slice U8) (hl : line.val.length = 20) (hid : h.id.val.length ≤ 100)
    (p : alloc.vec.Vec U8 × alloc.vec.Vec U8)
    (hp : keyshare_core.text.line_chars inst hash h index line = ok p)
    (t : Slice U8) (ht : AllChr t.val)
    (herr : symErrs (p.1.val ++ p.2.val) t.val ≤ (t.val.length / 2 - 19) / 2)
    (l : alloc.vec.Vec U8) (w : U32)
    (H : keyshare_core.text.rebuild_line t = ok (some (l, w))) :
    l.val = line.val ∧ keyshare_core.text.line_check inst hash h index line = ok w := by
  obtain ⟨c, hcheck, hcb, hp1, hp2l, hcode⟩ :=
    ok_of_spec (line_chars_code inst hash hh h index line hl hid) hp
  have hp1l : p.1.val.length = 38 := by
    rw [hp1]; simp [b32L_length 4 line.val (by omega), enc30L_length]
  have hp1c : AllChr p.1.val := by rw [hp1]; exact AllChr_append (b32L_chr _) (enc30L_chr _)
  have hpp1 : (pairs p.1.val).length = 19 := by rw [pairs_length, hp1l]
  -- The polynomial through the 19 information symbols.
  let pts := (List.range 19).map (fun j => (pt j, pt (cpSym ((pairs p.1.val).getD j (0#u8, 0#u8)))))
  have hnd : (pts.map Prod.fst).Nodup := by
    have : pts.map Prod.fst = (List.range 19).map pt := by simp [pts]
    rw [this]; exact nodup_pts 19 (by norm_num)
  obtain ⟨f, hfl, hf⟩ := lagrange_is_poly pts
  have hfl' : f.length ≤ 19 := by simpa [pts] using hfl
  have hf19 : ∀ j < 19, horner f (pt j) = pt (cpSym ((pairs p.1.val).getD j (0#u8, 0#u8))) := by
    intro j hj
    rw [← hf]; exact lagrange_at_point pts hnd _ _ (by simp [pts]; exact ⟨j, hj, rfl, rfl⟩)
  have hf12 := hcode f hfl' hf19
  -- Every printed symbol is on it.
  have hF : ∀ j < (pairs (p.1.val ++ p.2.val)).length, horner f (pt (0 + j)) =
      pt (cpSym ((pairs (p.1.val ++ p.2.val)).getD j (0#u8, 0#u8))) := by
    rw [pairs_append _ _ (by omega)]
    intro j hj
    simp only [List.length_append, hpp1, hp2l] at hj
    rw [Nat.zero_add]
    by_cases hj19 : j < 19
    · rw [List.getD_append _ _ _ _ (by omega)]; exact hf19 j hj19
    · rw [List.getD_append_right _ _ _ _ (by omega), hpp1]
      have := hf12 (j - 19) (by omega)
      rw [show 19 + (j - 19) = j by omega] at this
      exact this.symm
  have hFl : (pairs (p.1.val ++ p.2.val)).length = 31 := by
    rw [pairs_append _ _ (by omega), List.length_append, hpp1, hp2l]
  -- Reading the typed line.
  unfold keyshare_core.text.rebuild_line at H
  obtain ⟨i1, hi1, H⟩ := bind_eq_ok H
  have hi1v : i1.val = 38 := by have := ok_of_spec LINE_CHARS_spec hi1; exact this
  by_cases h1 : Slice.len t < i1
  · simp [h1] at H
  simp only [h1, ite_false] at H
  obtain ⟨i3, hi3, H⟩ := bind_eq_ok H
  have hi3v : i3.val = 24 := by have := ok_of_spec SPARE_CHARS_spec hi3; exact this
  obtain ⟨i4, hi4, H⟩ := bind_eq_ok H
  have hi4v : i4.val = 62 := by
    have := ok_of_spec (UScalar.add_spec (x := i1) (y := i3) (by rw [hi1v, hi3v]; scalar_tac)) hi4
    first | omega | (obtain ⟨h, _⟩ := this; omega) | scalar_tac
  by_cases h2 : Slice.len t > i4
  · simp [h2] at H
  simp only [h2, ite_false] at H
  have htl : 38 ≤ t.val.length ∧ t.val.length ≤ 62 := by
    constructor <;> scalar_tac
  obtain ⟨o, ho, H⟩ := bind_eq_ok H
  obtain ⟨wv, rfl, hwv⟩ := ok_of_spec (char_values_idx t ht) ho
  simp only at H
  obtain ⟨v1, hv1, H⟩ := bind_eq_ok H
  have hwvl : wv.val.length = t.val.length := by simpa using congrArg List.length hwv
  have hsy := ok_of_spec (symbols_of_vals (alloc.vec.Vec.deref wv) (by
    rw [deref_val_any, hwvl]; scalar_tac)) hv1
  rw [deref_val_any, symsN_idx t.val ht wv.val hwv] at hsy
  have hv1l : v1.val.length = t.val.length / 2 := by
    simpa [pairs_length] using congrArg List.length hsy
  obtain ⟨o1, ho1, H⟩ := bind_eq_ok H
  cases o1 with
  | none => simp at H
  | some info =>
  simp only at H
  have hmap : v1.val.map toGF10 = (pairs t.val).map (fun q => pt (cpSym q)) := by
    have : v1.val.map toGF10 = (v1.val.map (·.val)).map pt := by
      simp [List.map_map, Function.comp_def, toGF10_eq_pt]
    rw [this, hsy, List.map_map]; rfl
  have herr' : disagreements f (linePts (alloc.vec.Vec.deref v1).val) ≤
      ((alloc.vec.Vec.deref v1).length - 19) / 2 := by
    have hd := disag_le f (pairs t.val) (pairs (p.1.val ++ p.2.val)) 0 hF (by
      rw [hFl, pairs_length]; omega)
    simp only [linePts, deref_val_any, Slice.length, hmap, hv1l]
    rw [List.range_eq_range', ← pairs_length]
    refine hd.trans ?_
    have : symErrs (p.1.val ++ p.2.val) t.val ≤ (t.val.length / 2 - 19) / 2 := herr
    simpa [symErrs, pairs_length] using this
  obtain ⟨hinfl, hinfv⟩ := linecode_rebuild_correct (alloc.vec.Vec.deref v1) info f
    (by simp [Slice.length, deref_val_any, hv1l]; omega)
    (by simp [Slice.length, deref_val_any, hv1l]; omega) hfl' herr' ho1
  obtain ⟨v2, hv2, H⟩ := bind_eq_ok H
  have hv2v := ok_of_spec (symbol_chars_spec (alloc.vec.Vec.deref info) (by
    rw [deref_val_any, hinfl]; scalar_tac)) hv2
  rw [deref_val_any] at hv2v
  -- The rebuilt symbols are the printed ones.
  have hsame : info.val.map (fun s => symCharsN s.val) =
      (pairs p.1.val).map (fun q => symCharsN (cpSym q)) := by
    apply List.ext_getElem (by simp [hinfl, hpp1])
    intro i hi1' hi2'
    simp only [List.getElem_map]
    have hi : i < 19 := by simpa [hinfl] using hi1'
    have e := hinfv i hi
    rw [hf19 i hi, toGF10_eq_pt, List.getD_eq_getElem _ _ (by omega)] at e
    have em := pt_eq_mod e
    rw [List.getD_eq_getElem _ _ (by omega)] at em
    rw [← symCharsN_mod, em, symCharsN_mod]
  have hv2p : v2.val = p.1.val := by
    rw [hv2v, List.flatMap_def, show info.val.map symChars =
      info.val.map (fun s => symCharsN s.val) from rfl, hsame, flat_pairs _ hp1c, hp1l]
    exact List.take_of_length_le (by omega)
  obtain ⟨l', w', he, hl', hw'⟩ := ok_of_spec (direct_line_spec (alloc.vec.Vec.deref v2) line.val c.val []
    hl hcb (by rw [deref_val_any, hv2p, hp1]; simp)) H
  simp only [Option.some.injEq, Prod.mk.injEq] at he
  obtain ⟨rfl, rfl⟩ := he
  refine ⟨hl', ?_⟩
  rw [hcheck]; congr 1; exact UScalar.eq_of_val_eq hw'.symm

end

/-! ### In the words of `KeyshareSpec/Defs.lean` -/

theorem symbolPairs_eq {α : Type} (l : List α) : KeyshareSpec.symbolPairs l = pairs l := by
  induction l using pairs.induct with
  | case1 a b t ih => simp [KeyshareSpec.symbolPairs, pairs, ih]
  | case2 l h =>
    match l with
    | [] => simp [KeyshareSpec.symbolPairs, pairs]
    | [_] => simp [KeyshareSpec.symbolPairs, pairs]
    | a :: b :: t => exact absurd rfl (h a b t)

theorem symbolErrors_eq (F t : List U8) : KeyshareSpec.symbolErrors F t = symErrs F t := by
  simp [KeyshareSpec.symbolErrors, symErrs, symbolPairs_eq]

theorem allChr_of_alphabet (l : List U8) (h : ∀ c ∈ l, c ∈ KeyshareSpec.base32Alphabet) : AllChr l := by
  intro c hc
  have hm : c ∈ alphaL := h c hc
  refine ⟨alphaL.idxOf c, ?_⟩
  have hlt' : alphaL.idxOf c < alphaL.length := List.idxOf_lt_length_iff.mpr hm
  have hlt : alphaL.idxOf c < 32 := by simpa [alphaL_length] using hlt'
  simp only [chr, Nat.mod_eq_of_lt hlt]
  rw [List.getD_eq_getElem _ _ hlt', List.getElem_idxOf]

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

theorem typos_in_a_line_proof (hh : HashOk inst hash) (h : keyshare_core.text.Header)
    (hv : keyshare_core.text.header_valid h = ok true) (index : Usize)
    (line : Slice U8) (hl : line.length = 20) (p : alloc.vec.Vec U8 × alloc.vec.Vec U8)
    (hp : keyshare_core.text.line_chars inst hash h index line = ok p)
    (typed : Slice U8) (htyped : ∀ c ∈ typed.val, c ∈ KeyshareSpec.base32Alphabet)
    (herr : KeyshareSpec.symbolErrors (p.1.val ++ p.2.val) typed.val ≤ (typed.length / 2 - 19) / 2)
    (l : alloc.vec.Vec U8) (w : U32)
    (H : keyshare_core.text.rebuild_line typed = ok (some (l, w))) :
    l.val = line.val ∧ keyshare_core.text.line_check inst hash h index line = ok w :=
  rebuild_line_sound inst hash hh h index line hl (by rw [(header_valid_true h hv).id_len]; omega) p hp
    typed (allChr_of_alphabet _ htyped) (by rw [← symbolErrors_eq]; exact herr) l w H

end

end KeyshareCode
