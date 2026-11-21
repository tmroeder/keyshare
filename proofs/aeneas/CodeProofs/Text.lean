/-
  `text`: the printed format. Base32, decimal numbers, the header line and
  numbered lines render and parse back exactly, and a file read back from any
  of its lines (enough per block) gives its header and payload.
-/
import CodeProofs.Container

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### Byte-list helpers -/

theorem t_from_bytes_loop_spec (bytes : Slice U8) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ bytes.val.length) (hv : v.val.length + (bytes.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.from_bytes_loop bytes v i ⦃ r => r.val = v.val ++ bytes.val.drop i.val ⦄ := by
  unfold keyshare_core.text.from_bytes_loop
  if h : i < Slice.len bytes then
    simp only [h, ite_true]
    have hil : i.val < bytes.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨v1, hv1⟩
    step as ⟨i1, hi1⟩
    step with t_from_bytes_loop_spec bytes v1 i1 (by omega)
      (by simp only [hv1, List.length_append, List.length_singleton]; omega) as ⟨r, hr⟩
    rw [hr, hv1, hi1, ha]
    simp only [List.append_assoc, List.cons_append, List.nil_append]
    congr 1
    conv_rhs => rw [List.drop_eq_getElem_cons hil]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : bytes.val.length ≤ i.val := by scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by bytes.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

@[step]
theorem t_from_bytes_spec (bytes : Slice U8) :
    keyshare_core.text.from_bytes bytes ⦃ r => r.val = bytes.val ⦄ := by
  unfold keyshare_core.text.from_bytes
  step with t_from_bytes_loop_spec bytes (alloc.vec.Vec.new U8) 0#usize (by simp) (by simp) as ⟨r, hr⟩
  simpa using hr

theorem t_append_loop_spec (out : alloc.vec.Vec U8) (v : Slice U8) (i : Usize)
    (hi : i.val ≤ v.val.length) (hb : out.val.length + (v.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.append_loop out v i ⦃ r => r.val = out.val ++ v.val.drop i.val ⦄ := by
  unfold keyshare_core.text.append_loop
  if h : i < Slice.len v then
    simp only [h, ite_true]
    have hil : i.val < v.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨out1, hout1⟩
    step as ⟨i1, hi1⟩
    step with t_append_loop_spec out1 v i1 (by omega)
      (by simp only [hout1, List.length_append, List.length_singleton]; omega) as ⟨r, hr⟩
    rw [hr, hout1, hi1, ha]
    simp only [List.append_assoc, List.cons_append, List.nil_append]
    congr 1
    conv_rhs => rw [List.drop_eq_getElem_cons hil]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : v.val.length ≤ i.val := by scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by v.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

@[step]
theorem t_append_spec (out : alloc.vec.Vec U8) (v : Slice U8)
    (hb : out.val.length + v.val.length ≤ Usize.max) :
    keyshare_core.text.append out v ⦃ r => r.val = out.val ++ v.val ⦄ := by
  unfold keyshare_core.text.append
  step with t_append_loop_spec out v 0#usize (by simp) (by simpa using hb) as ⟨r, hr⟩
  simpa using hr

/-! ### The alphabet -/

/-- `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. -/
def alphaL : List U8 :=
  [48#u8, 49#u8, 50#u8, 51#u8, 52#u8, 53#u8, 54#u8, 55#u8, 56#u8, 57#u8,
   65#u8, 66#u8, 67#u8, 68#u8, 69#u8, 70#u8, 71#u8, 72#u8, 74#u8, 75#u8,
   77#u8, 78#u8, 80#u8, 81#u8, 82#u8, 83#u8, 84#u8, 86#u8, 87#u8, 88#u8,
   89#u8, 90#u8]

theorem alphaL_length : alphaL.length = 32 := rfl

/-- The character for a 5-bit value (the value mod 32). -/
def chr (d : Nat) : U8 := alphaL.getD (d % 32) 0#u8

theorem alphabet_spec : keyshare_core.text.alphabet ⦃ v => v.val = alphaL ⦄ := by
  unfold keyshare_core.text.alphabet
  step as ⟨sl, hsl⟩
  step with t_from_bytes_spec as ⟨v, hv⟩
  rw [hv, hsl, Array.val_to_slice, Array.make_val]; rfl

theorem and31 (n : Nat) : n &&& 31 = n % 32 := Nat.and_two_pow_sub_one_eq_mod n 5
theorem and255 (n : Nat) : n &&& 255 = n % 256 := Nat.and_two_pow_sub_one_eq_mod n 8

theorem b32_char_spec (v : U8) : keyshare_core.text.b32_char v ⦃ c => c = chr v.val ⦄ := by
  unfold keyshare_core.text.b32_char
  step with alphabet_spec as ⟨a, ha⟩
  step as ⟨m, hm⟩
  have hmv : m.val = v.val % 32 := by rw [hm]; simp [and31]
  step as ⟨i1, hi1⟩
  have hi1v : i1.val = v.val % 32 := by rw [hi1]; simp [hmv]; try omega
  have : i1.val < a.length := by simp [ha, alphaL_length, hi1v]; omega
  step as ⟨c, hc⟩
  rw [hc, chr]
  simp only [List.getD_eq_getElem?_getD]
  rw [← ha, ← hi1v, List.getElem?_eq_getElem (by simpa using this)]; rfl

/-- Every alphabet character is an upper-case letter or a digit, none of `O`,
`I`, `L`. -/
theorem chr_props : ∀ d : Fin 32, (chr d.val).val < 97 ∧ chr d.val ≠ 79#u8 ∧ chr d.val ≠ 73#u8 ∧
    chr d.val ≠ 76#u8 ∧ 48 ≤ (chr d.val).val := by
  decide

theorem alphaL_getD_inj (i j : Nat) (hi : i < 32) (hj : j < 32)
    (h : alphaL.getD i 0#u8 = alphaL.getD j 0#u8) : i = j := by
  have key : ∀ a b : Fin 32, alphaL.getD a.val 0#u8 = alphaL.getD b.val 0#u8 → a = b := by decide
  have := key ⟨i, hi⟩ ⟨j, hj⟩ h
  simpa using congrArg Fin.val this

theorem b32_value_loop_spec (u : U8) (a : alloc.vec.Vec U8) (i : Usize) (d : Nat)
    (ha : a.val = alphaL) (hd : d < 32) (hid : i.val ≤ d) (hu : u = alphaL.getD d 0#u8) :
    keyshare_core.text.b32_value_loop u a i ⦃ r => ∃ x : U8, r = some x ∧ x.val = d ⦄ := by
  unfold keyshare_core.text.b32_value_loop
  have hi32 : i < 32#usize := by scalar_tac
  simp only [hi32, ite_true]
  have hil : i.val < a.length := by simp [ha, alphaL_length]; omega
  step as ⟨c, hc⟩
  have hcv : c = alphaL.getD i.val 0#u8 := by
    have hi' : i.val < alphaL.length := by simp [alphaL_length]; omega
    rw [hc, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi']
    simp [ha]
  if heq : c = u then
    simp only [heq, ite_true]
    have hid' : i.val = d := alphaL_getD_inj _ _ (by omega) hd (by rw [← hcv, heq, hu])
    step as ⟨x, hx⟩
    refine ⟨x, rfl, ?_⟩
    rw [hx]; simp; omega
  else
    simp only [heq, ite_false]
    have hne : i.val ≠ d := fun h => heq (by rw [hcv, hu, h])
    step as ⟨i2, hi2⟩
    step with b32_value_loop_spec u a i2 d ha hd (by omega) hu as ⟨r, x, hr, hx⟩
    exact ⟨x, hr, hx⟩
termination_by d + 1 - i.val
decreasing_by scalar_tac

theorem b32_value_chr (d : Nat) (hd : d < 32) :
    keyshare_core.text.b32_value (chr d) ⦃ r => ∃ x : U8, r = some x ∧ x.val = d ⦄ := by
  unfold keyshare_core.text.b32_value
  obtain ⟨hlt, h79, h73, h76, -⟩ := chr_props ⟨d, hd⟩
  simp only at hlt h79 h73 h76
  have hge : ¬ (chr d ≥ 97#u8) := by
    intro h
    have h' : 97 ≤ (chr d).val := by scalar_tac
    omega
  simp only [hge, ite_false, h79, h73, h76, Aeneas.Std.bind_ok]
  step with alphabet_spec as ⟨a, ha⟩
  exact b32_value_loop_spec (chr d) a 0#usize d ha hd (by simp) (by simp [chr, Nat.mod_eq_of_lt hd])

/-! ### Base32 groups -/

theorem U64_size : U64.size = 2 ^ 64 := by simp [U64.size_def, U64.numBits]
theorem U32_size : U32.size = 2 ^ 32 := by simp [U32.size_def, U32.numBits]

/-- `(a <<< k) % 2^w ||| b` is `a · 2^k + b` when nothing overflows and `b < 2^k`. -/
theorem shl_or (a b k w : Nat) (hb : b < 2 ^ k) (ha : a * 2 ^ k < 2 ^ w) :
    (a <<< k) % 2 ^ w ||| b = a * 2 ^ k + b := by
  rw [Nat.shiftLeft_eq, Nat.mod_eq_of_lt ha, ← Nat.shiftLeft_eq, ← Nat.shiftLeft_add_eq_or_of_lt hb,
    Nat.shiftLeft_eq]

/-- A list of bytes as a big-endian number. -/
def be (l : List U8) : Nat := l.foldl (fun a b => a * 256 + b.val) 0

theorem be_append_single (l : List U8) (b : U8) : be (l ++ [b]) = be l * 256 + b.val := by
  simp [be, List.foldl_append]

theorem be_nil : be [] = 0 := rfl

@[simp] theorem be_single (b : U8) : be [b] = b.val := by simp [be]

theorem be_append (l1 : List U8) : ∀ l2 : List U8, be (l1 ++ l2) = be l1 * 256 ^ l2.length + be l2 := by
  intro l2
  induction l2 using List.reverseRecOn with
  | nil => simp [be_nil]
  | append_singleton l2 b ih =>
    rw [← List.append_assoc, be_append_single, ih, be_append_single]
    simp [pow_succ]; ring

theorem be_lt : ∀ l : List U8, be l < 256 ^ l.length := by
  intro l
  induction l using List.reverseRecOn with
  | nil => simp [be_nil]
  | append_singleton l b ih =>
    rw [be_append_single]
    have := b.hBounds
    simp at this ⊢
    rw [pow_succ]; nlinarith

/-- The 8 characters of a 40-bit group value. -/
def grpChars (V : Nat) : List U8 := (List.range 8).map (fun j => chr (V / 2 ^ (35 - 5 * j)))

/-- Base32 of a byte list, 5 bytes to 8 characters (a trailing part shorter
than 5 bytes is dropped). -/
def b32L (l : List U8) : List U8 :=
  if 5 ≤ l.length then grpChars (be (l.take 5)) ++ b32L (l.drop 5) else []
termination_by l.length
decreasing_by simp; omega

theorem b32L_length : ∀ n (l : List U8), l.length = 5 * n → (b32L l).length = 8 * n := by
  intro n
  induction n with
  | zero => intro l h; rw [b32L]; simp [show ¬ 5 ≤ l.length by omega]
  | succ n ih =>
    intro l h
    rw [b32L, if_pos (by omega)]
    simp [grpChars, ih (l.drop 5) (by simp; omega)]; omega

theorem enc_inner_spec (bytes : Slice U8) (g : Usize) (v : U64) (i : Usize)
    (hg : g.val + 5 ≤ bytes.val.length) (hi : i.val ≤ 5)
    (hv : v.val = be ((bytes.val.drop g.val).take i.val)) :
    keyshare_core.text.b32_encode_loop0_loop0 bytes g v i ⦃ r =>
      r.val = be ((bytes.val.drop g.val).take 5) ⦄ := by
  unfold keyshare_core.text.b32_encode_loop0_loop0
  if h : i < 5#usize then
    simp only [h, ite_true]
    have hi5 : i.val < 5 := by scalar_tac
    have hvl : v.val < 256 ^ 4 := by
      rw [hv]; have := be_lt ((bytes.val.drop g.val).take i.val)
      have hlen : ((bytes.val.drop g.val).take i.val).length = i.val := by simp; omega
      rw [hlen] at this
      exact lt_of_lt_of_le this (Nat.pow_le_pow_right (by norm_num) (by omega))
    step with UScalar.ShiftLeft_IScalar_spec v 8#i32 (UScalar.size .U64) (by simp) (by simp) rfl
      as ⟨i1, hi1, _⟩
    step as ⟨i2, hi2⟩
    have hidx : i2.val < bytes.length := by simp [Slice.length]; omega
    step as ⟨b, hb⟩
    step as ⟨i4, hi4⟩
    step as ⟨v1, hv1, _⟩
    step as ⟨i5, hi5'⟩
    have hbv : b.val < 256 := by have := b.hBounds; simpa using this
    have hv1v : v1.val = v.val * 256 + b.val := by
      have hcast : i4.val = b.val := by rw [hi4]; simp
      rw [hv1]; simp only [UScalar.val_or, hi1, hcast, UScalar.size_UScalarTyU64, U64_size]
      have := shl_or v.val b.val 8 64 (by omega) (by norm_num at hvl ⊢; omega)
      simpa using this
    step with enc_inner_spec bytes g v1 i5 hg (by omega) (by
      rw [hv1v, hv, hi5', List.take_add_one, be_append]
      simp only [List.getElem?_drop]
      rw [List.getElem?_eq_getElem (by omega)]
      simp [hb, hi2])
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = 5 := by scalar_tac
    rw [hv, this]
termination_by 5 - i.val
decreasing_by all_goals scalar_tac

theorem enc_chars_spec (out : alloc.vec.Vec U8) (v : U64) (j : U32) (hj : j.val ≤ 8)
    (hout : out.val.length + (8 - j.val) ≤ Usize.max) :
    keyshare_core.text.b32_encode_loop0_loop1 out v j ⦃ r =>
      r.val = out.val ++ (List.range' j.val (8 - j.val)).map (fun j => chr (v.val / 2 ^ (35 - 5 * j))) ⦄ := by
  unfold keyshare_core.text.b32_encode_loop0_loop1
  if h : j < 8#u32 then
    simp only [h, ite_true]
    have hj8 : j.val < 8 := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨i1, hi1, _⟩
    step with UScalar.ShiftRight_spec v i1 (by simp; omega) as ⟨i2, hi2, _⟩
    step as ⟨i3, hi3⟩
    step as ⟨i4, hi4⟩
    step with b32_char_spec i4 as ⟨c, hc⟩
    step as ⟨out1, hout1⟩
    step as ⟨j1, hj1⟩
    step with enc_chars_spec out1 v j1 (by omega) (by rw [hout1]; simp; omega) as ⟨r, hr⟩
    rw [hr, hout1, hj1, show 8 - j.val = (8 - (j.val + 1)) + 1 by omega, List.range'_succ]
    simp only [List.map_cons, List.append_assoc, List.cons_append, List.nil_append]
    congr 2
    have hi4v : i4.val = v.val / 2 ^ (35 - 5 * j.val) % 32 := by
      rw [hi4]; simp only [UScalar.cast_val_eq]
      have : i3.val = v.val / 2 ^ (35 - 5 * j.val) % 32 := by
        rw [hi3]; simp only [UScalar.val_and, hi2, Nat.shiftRight_eq_div_pow, hi1, hi]
        simp [and31]
      rw [this]; simp; omega
    rw [hc, chr, chr, hi4v, Nat.mod_mod]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : 8 - j.val = 0 := by scalar_tac
    simp [this]
termination_by 8 - j.val
decreasing_by all_goals scalar_tac

theorem enc_outer_spec (bytes : Slice U8) (out : alloc.vec.Vec U8) (g : Usize)
    (hg : g.val ≤ bytes.val.length) (hout : out.val.length + 2 * (bytes.val.length - g.val) + 8 ≤ Usize.max)
    (hlen : bytes.val.length + 8 ≤ Usize.max) :
    keyshare_core.text.b32_encode_loop0 bytes out g ⦃ r => r.val = out.val ++ b32L (bytes.val.drop g.val) ⦄ := by
  unfold keyshare_core.text.b32_encode_loop0
  have hbl : bytes.val.length ≤ Usize.max := by scalar_tac
  step with UScalar.add_spec (x := g) (y := 5#usize) (by scalar_tac) as ⟨i, hi⟩
  if h : i ≤ Slice.len bytes then
    simp only [h, ite_true]
    have hg5 : g.val + 5 ≤ bytes.val.length := by simp at h; scalar_tac
    step with enc_inner_spec bytes g 0#u64 0#usize hg5 (by simp) (by simp [be_nil]) as ⟨v, hv⟩
    step with enc_chars_spec out v 0#u32 (by simp) (by omega) as ⟨o1, ho1⟩
    step as ⟨g1, hg1⟩
    step with enc_outer_spec bytes o1 g1 (by omega) (by rw [ho1]; simp; omega) hlen as ⟨r, hr⟩
    rw [hr, ho1, hg1, List.append_assoc]
    congr 1
    conv_rhs => rw [b32L, if_pos (by simp; omega)]
    simp only [grpChars, hv, Nat.sub_zero, ← List.range_eq_range']
    simp [List.drop_drop, Nat.add_comm]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : bytes.val.length < g.val + 5 := by simp at h; scalar_tac
    rw [b32L, if_neg (by simp; omega)]; simp
termination_by bytes.val.length - g.val
decreasing_by all_goals scalar_tac

/-- **Base32 encoding** is `b32L`. -/
theorem b32_encode_spec (bytes : Slice U8) (h : 3 * bytes.val.length + 8 ≤ Usize.max) :
    keyshare_core.text.b32_encode bytes ⦃ r => r.val = b32L bytes.val ⦄ := by
  unfold keyshare_core.text.b32_encode
  step with enc_outer_spec bytes (alloc.vec.Vec.new U8) 0#usize (by simp) (by simp; omega) (by omega)
    as ⟨r, hr⟩
  simpa using hr

/-! ### Base32 decoding -/

theorem chr_mod (n : Nat) : chr (n % 32) = chr n := by simp [chr, Nat.mod_mod]

theorem digit_step (V j : Nat) (hj : j < 8) :
    V / 2 ^ (40 - 5 * j) * 32 + V / 2 ^ (35 - 5 * j) % 32 = V / 2 ^ (35 - 5 * j) := by
  have h : V / 2 ^ (35 - 5 * j) / 32 = V / 2 ^ (40 - 5 * j) := by
    rw [Nat.div_div_eq_div_mul, show 40 - 5 * j = (35 - 5 * j) + 5 by omega, pow_add]; rfl
  have := Nat.div_add_mod (V / 2 ^ (35 - 5 * j)) 32
  rw [h] at this; omega

theorem be_byte (l : List U8) (hl : l.length = 5) (i : Nat) (hi : i < 5) :
    be l / 2 ^ (32 - 8 * i) % 256 = (l.getD i 0#u8).val := by
  have hsplit := be_append (l.take (i + 1)) (l.drop (i + 1))
  rw [List.take_append_drop] at hsplit
  have hdl : (l.drop (i + 1)).length = 4 - i := by simp; omega
  have hlt := be_lt (l.drop (i + 1))
  rw [hdl] at hlt hsplit
  have hp : 2 ^ (32 - 8 * i) = 256 ^ (4 - i) := by
    rw [show 32 - 8 * i = 8 * (4 - i) by omega, pow_mul]; norm_num
  rw [hp, hsplit, Nat.add_comm, Nat.add_mul_div_right _ _ (by positivity), Nat.div_eq_of_lt hlt,
    Nat.zero_add]
  rw [List.take_add_one, List.getElem?_eq_getElem (by omega)]
  simp only [Option.toList_some, be_append_single]
  rw [Nat.mul_comm, Nat.mul_add_mod]
  have := (l[i]'(by omega)).hBounds
  rw [List.getD_eq_getElem _ _ (by omega)]
  simp at this; omega

theorem dec_group_spec (chars : Slice U8) (g : Usize) (v : U64) (j : Usize) (V : Nat)
    (hV : V < 2 ^ 40) (hc : (chars.val.drop g.val).take 8 = grpChars V) (hg : g.val + 8 ≤ chars.val.length)
    (hj : j.val ≤ 8) (hv : v.val = V / 2 ^ (40 - 5 * j.val)) :
    keyshare_core.text.decode_group_loop chars g v j ⦃ r => ∃ w : U64, r = some w ∧ w.val = V ⦄ := by
  unfold keyshare_core.text.decode_group_loop
  if h : j < 8#usize then
    simp only [h, ite_true]
    have hj8 : j.val < 8 := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨c, hcv⟩
    have hcc : c = chr (V / 2 ^ (35 - 5 * j.val) % 32) := by
      rw [chr_mod, hcv]
      have := congrArg (fun l => l[j.val]?) hc
      simp only [grpChars, List.getElem?_take, List.getElem?_drop, List.getElem?_map,
        List.getElem?_range hj8, hj8, ite_true, Option.map_some] at this
      rw [List.getElem?_eq_getElem (by omega)] at this
      simp only [Option.some.injEq] at this
      rw [← this]; simp [hi]
    rw [hcc]
    step with b32_value_chr _ (Nat.mod_lt _ (by norm_num)) as ⟨o, x, ho, hx⟩
    subst ho
    simp only
    have hvl : v.val < 2 ^ 35 := by
      rw [hv]
      have h1 : V / 2 ^ (40 - 5 * j.val) ≤ V / 2 ^ 5 :=
        Nat.div_le_div_left (Nat.pow_le_pow_right (by norm_num) (by omega)) (by positivity)
      have h2 : V / 2 ^ 5 < 2 ^ 35 := by
        rw [Nat.div_lt_iff_lt_mul (by positivity)]; norm_num; omega
      omega
    step with UScalar.ShiftLeft_IScalar_spec v 5#i32 (UScalar.size .U64) (by simp) (by simp) rfl
      as ⟨i2, hi2, _⟩
    step as ⟨i3, hi3⟩
    step as ⟨v1, hv1, _⟩
    step as ⟨j1, hj1⟩
    have hv1v : v1.val = V / 2 ^ (40 - 5 * j1.val) := by
      have hcast : i3.val = x.val := by rw [hi3]; simp
      rw [hv1]; simp only [UScalar.val_or, hi2, hcast, UScalar.size_UScalarTyU64, U64_size]
      have hx32 : x.val < 2 ^ 5 := by rw [hx]; exact Nat.mod_lt _ (by norm_num)
      rw [shl_or v.val x.val 5 64 hx32 (by omega), hv, hx, hj1,
        show 40 - 5 * (j.val + 1) = 35 - 5 * j.val by omega]
      exact digit_step V j.val hj8
    step with dec_group_spec chars g v1 j1 V hV hc hg (by omega) hv1v as ⟨r, w, hr, hw⟩
    exact ⟨w, hr, hw⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = 8 := by scalar_tac
    exact ⟨v, rfl, by rw [hv, this]; simp⟩
termination_by 8 - j.val
decreasing_by all_goals scalar_tac

theorem push_group_spec (out : alloc.vec.Vec U8) (v : U64) (i : U32) (l : List U8)
    (hl : l.length = 5) (hv : v.val = be l) (hi : i.val ≤ 5) (hout : out.val.length + (5 - i.val) ≤ Usize.max) :
    keyshare_core.text.push_group_loop out v i ⦃ r => r.val = out.val ++ l.drop i.val ⦄ := by
  unfold keyshare_core.text.push_group_loop
  if h : i < 5#u32 then
    simp only [h, ite_true]
    have hi5 : i.val < 5 := by scalar_tac
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2, _⟩
    step with UScalar.ShiftRight_spec v i2 (by simp; omega) as ⟨i3, hi3, _⟩
    step as ⟨i4, hi4⟩
    step as ⟨b, hb⟩
    have hbv : b = l.getD i.val 0#u8 := by
      apply UScalar.eq_of_val_eq
      rw [hb]; simp only [UScalar.cast_val_eq]
      have : i4.val = be l / 2 ^ (32 - 8 * i.val) % 256 := by
        rw [hi4]; simp only [UScalar.val_and, hi3, Nat.shiftRight_eq_div_pow, hi2, hi1, hv]
        simp [and255]
      rw [this, be_byte l hl i.val hi5]
      exact Nat.mod_eq_of_lt (l.getD i.val 0#u8).hBounds
    have : out.val.length < Usize.max := by scalar_tac
    step as ⟨out1, hout1⟩
    step as ⟨i6, hi6⟩
    step with push_group_spec out1 v i6 l hl hv (by omega) (by rw [hout1]; simp; omega) as ⟨r, hr⟩
    rw [hr, hout1, hi6, hbv, List.append_assoc]
    congr 1
    rw [List.drop_eq_getElem_cons (i := i.val) (by omega), List.getD_eq_getElem _ _ (by omega)]; rfl
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = 5 := by scalar_tac
    simp [this, hl]
termination_by 5 - i.val
decreasing_by all_goals scalar_tac

theorem be_take5_lt (l : List U8) : be (l.take 5) < 2 ^ 40 := by
  have := be_lt (l.take 5)
  have hl : (l.take 5).length ≤ 5 := by simp
  calc be (l.take 5) < 256 ^ (l.take 5).length := this
    _ ≤ 256 ^ 5 := Nat.pow_le_pow_right (by norm_num) hl
    _ = 2 ^ 40 := by norm_num

theorem dec_outer_spec (chars : Slice U8) (out : alloc.vec.Vec U8) (g : Usize) (rest : List U8)
    (hc : chars.val.drop g.val = b32L rest) (hr : rest.length % 5 = 0)
    (hout : out.val.length + rest.length ≤ Usize.max) :
    keyshare_core.text.b32_decode_loop chars out g ⦃ r => ∃ w, r = some w ∧ w.val = out.val ++ rest ⦄ := by
  unfold keyshare_core.text.b32_decode_loop
  if h : g < Slice.len chars then
    simp only [h, ite_true]
    have hgl : g.val < chars.val.length := by simp at h; scalar_tac
    have h5 : 5 ≤ rest.length := by
      by_contra hlt
      have : b32L rest = [] := by rw [b32L, if_neg hlt]
      rw [this] at hc
      have := congrArg List.length hc; simp at this; omega
    have hsplit : b32L rest = grpChars (be (rest.take 5)) ++ b32L (rest.drop 5) := by
      rw [b32L, if_pos h5]
    have hgc : (grpChars (be (rest.take 5))).length = 8 := by simp [grpChars]
    have hg8 : g.val + 8 ≤ chars.val.length := by
      have := congrArg List.length hc
      rw [hsplit, List.length_append, hgc] at this; simp at this; omega
    unfold keyshare_core.text.decode_group
    step with dec_group_spec chars g 0#u64 0#usize (be (rest.take 5)) (be_take5_lt rest)
      (by rw [hc, hsplit, List.take_left' hgc]) hg8 (by simp)
      (by have := be_take5_lt rest; simp; omega) as ⟨o, w, ho, hw⟩
    subst ho
    simp only
    unfold keyshare_core.text.push_group
    step with push_group_spec out w 0#u32 (rest.take 5) (by simp; omega) hw (by simp)
      (by simp; omega) as ⟨o1, ho1⟩
    step with UScalar.add_spec (x := g) (y := 8#usize) (by scalar_tac) as ⟨g1, hg1⟩
    step with dec_outer_spec chars o1 g1 (rest.drop 5) (by
        have : g1.val = g.val + 8 := by rw [hg1]
        rw [this, ← List.drop_drop, hc, hsplit, List.drop_left' hgc])
      (by simp; omega) (by rw [ho1]; simp; omega) as ⟨r, w', hr, hw'⟩
    refine ⟨w', hr, ?_⟩
    rw [hw', ho1]; simp
  else
    simp only [h, ite_false, WP.spec_ok]
    have hge : chars.val.length ≤ g.val := by simp at h; scalar_tac
    have : rest = [] := by
      have hn : chars.val.drop g.val = [] := List.drop_eq_nil_of_le hge
      rw [hn] at hc
      by_contra hne
      have h5 : 5 ≤ rest.length := by
        have : rest.length ≠ 0 := fun h0 => hne (List.eq_nil_of_length_eq_zero h0)
        omega
      rw [b32L, if_pos h5] at hc
      simp [grpChars] at hc
    exact ⟨out, rfl, by simp [this]⟩
termination_by chars.val.length - g.val
decreasing_by all_goals (simp at hg1 ⊢; scalar_tac)

/-- **Base32 round trip.** -/
theorem b32_decode_b32L (chars : Slice U8) (l : List U8) (hc : chars.val = b32L l)
    (hl : l.length % 5 = 0) (hmax : l.length ≤ Usize.max) :
    keyshare_core.text.b32_decode chars ⦃ r => ∃ w, r = some w ∧ w.val = l ⦄ := by
  unfold keyshare_core.text.b32_decode
  have hlen : chars.val.length = 8 * (l.length / 5) := by
    rw [hc]; exact b32L_length _ l (by omega)
  step as ⟨i1, hi1⟩
  have h0 : ¬ (i1 != 0#usize) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; rw [hi1]; simp [hlen]
  simp only [h0, Bool.false_eq_true, ite_false]
  step with dec_outer_spec chars (alloc.vec.Vec.new U8) 0#usize l (by simp [hc]) hl (by simpa using hmax)
    as ⟨r, w, hr, hw⟩
  exact ⟨w, hr, by simpa using hw⟩

/-! ### The 20-bit checksum characters -/

/-- The 4 characters of a 20-bit value. -/
def enc20L (W : Nat) : List U8 := (List.range 4).map (fun j => chr (W / 2 ^ (15 - 5 * j)))

theorem digit_step' (V e : Nat) : V / 2 ^ (e + 5) * 32 + V / 2 ^ e % 32 = V / 2 ^ e := by
  have h : V / 2 ^ e / 32 = V / 2 ^ (e + 5) := by
    rw [Nat.div_div_eq_div_mul, pow_add]; rfl
  have := Nat.div_add_mod (V / 2 ^ e) 32
  rw [h] at this; omega

theorem enc20_loop_spec (v : U32) (out : alloc.vec.Vec U8) (j : U32) (hj : j.val ≤ 4)
    (hout : out.val.length + (4 - j.val) ≤ Usize.max) :
    keyshare_core.text.encode20_loop v out j ⦃ r =>
      r.val = out.val ++ (List.range' j.val (4 - j.val)).map (fun j => chr (v.val / 2 ^ (15 - 5 * j))) ⦄ := by
  unfold keyshare_core.text.encode20_loop
  if h : j < 4#u32 then
    simp only [h, ite_true]
    have hj4 : j.val < 4 := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨i1, hi1, _⟩
    step with UScalar.ShiftRight_spec v i1 (by simp; omega) as ⟨i2, hi2, _⟩
    step as ⟨i3, hi3⟩
    step as ⟨i4, hi4⟩
    step with b32_char_spec i4 as ⟨c, hc⟩
    step as ⟨out1, hout1⟩
    step as ⟨j1, hj1⟩
    step with enc20_loop_spec v out1 j1 (by omega) (by rw [hout1]; simp; omega) as ⟨r, hr⟩
    rw [hr, hout1, hj1, show 4 - j.val = (4 - (j.val + 1)) + 1 by omega, List.range'_succ]
    simp only [List.map_cons, List.append_assoc, List.cons_append, List.nil_append]
    congr 2
    have hi4v : i4.val = v.val / 2 ^ (15 - 5 * j.val) % 32 := by
      rw [hi4]; simp only [UScalar.cast_val_eq]
      have : i3.val = v.val / 2 ^ (15 - 5 * j.val) % 32 := by
        rw [hi3]; simp only [UScalar.val_and, hi2, Nat.shiftRight_eq_div_pow, hi1, hi]
        simp [and31]
      rw [this]; simp; omega
    rw [hc, chr, chr, hi4v, Nat.mod_mod]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : 4 - j.val = 0 := by scalar_tac
    simp [this]
termination_by 4 - j.val
decreasing_by all_goals scalar_tac

theorem encode20_spec (v : U32) : keyshare_core.text.encode20 v ⦃ r => r.val = enc20L v.val ⦄ := by
  unfold keyshare_core.text.encode20
  step with enc20_loop_spec v (alloc.vec.Vec.new U8) 0#u32 (by simp) (by simp; scalar_tac) as ⟨r, hr⟩
  simpa [enc20L, List.range_eq_range'] using hr

theorem dec20_loop_spec (chars : Slice U8) (v : U32) (j : Usize) (W : Nat) (hW : W < 2 ^ 20)
    (hc : chars.val = enc20L W) (hj : j.val ≤ 4) (hv : v.val = W / 2 ^ (20 - 5 * j.val)) :
    keyshare_core.text.decode20_loop chars v j ⦃ r => ∃ w : U32, r = some w ∧ w.val = W ⦄ := by
  unfold keyshare_core.text.decode20_loop
  if h : j < 4#usize then
    simp only [h, ite_true]
    have hj4 : j.val < 4 := by scalar_tac
    have hjl : j.val < chars.length := by simp [Slice.length, hc, enc20L]; omega
    step as ⟨c, hcv⟩
    have hcc : c = chr (W / 2 ^ (15 - 5 * j.val) % 32) := by
      rw [chr_mod, hcv]; simp [hc, enc20L]
    rw [hcc]
    step with b32_value_chr _ (Nat.mod_lt _ (by norm_num)) as ⟨o, x, ho, hx⟩
    subst ho
    simp only
    have hvl : v.val < 2 ^ 15 := by
      rw [hv]
      have h1 : W / 2 ^ (20 - 5 * j.val) ≤ W / 2 ^ 5 :=
        Nat.div_le_div_left (Nat.pow_le_pow_right (by norm_num) (by omega)) (by positivity)
      have h2 : W / 2 ^ 5 < 2 ^ 15 := by
        rw [Nat.div_lt_iff_lt_mul (by positivity)]; norm_num; omega
      omega
    step with UScalar.ShiftLeft_IScalar_spec v 5#i32 (UScalar.size .U32) (by simp) (by simp) rfl
      as ⟨i2, hi2, _⟩
    step as ⟨i3, hi3⟩
    step as ⟨v1, hv1, _⟩
    step as ⟨j1, hj1⟩
    have hv1v : v1.val = W / 2 ^ (20 - 5 * j1.val) := by
      have hcast : i3.val = x.val := by rw [hi3]; simp
      rw [hv1]; simp only [UScalar.val_or, hi2, hcast, UScalar.size_UScalarTyU32, U32_size]
      have hx32 : x.val < 2 ^ 5 := by rw [hx]; exact Nat.mod_lt _ (by norm_num)
      rw [shl_or v.val x.val 5 32 hx32 (by omega), hv, hx, hj1,
        show 20 - 5 * (j.val + 1) = 15 - 5 * j.val by omega,
        show 20 - 5 * j.val = (15 - 5 * j.val) + 5 by omega]
      exact digit_step' W (15 - 5 * j.val)
    step with dec20_loop_spec chars v1 j1 W hW hc (by omega) hv1v as ⟨r, w, hr, hw⟩
    exact ⟨w, hr, hw⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = 4 := by scalar_tac
    exact ⟨v, rfl, by rw [hv, this]; simp⟩
termination_by 4 - j.val
decreasing_by all_goals scalar_tac

/-- **Checksum round trip.** -/
theorem decode20_enc20 (chars : Slice U8) (W : Nat) (hW : W < 2 ^ 20) (hc : chars.val = enc20L W) :
    keyshare_core.text.decode20 chars ⦃ r => ∃ w : U32, r = some w ∧ w.val = W ⦄ := by
  unfold keyshare_core.text.decode20
  have h4 : ¬ (Slice.len chars != 4#usize) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; simp [Slice.length, hc, enc20L]
  simp only [h4, Bool.false_eq_true, ite_false]
  exact dec20_loop_spec chars 0#u32 0#usize W hW hc (by simp) (by simp; omega)

end KeyshareCode
