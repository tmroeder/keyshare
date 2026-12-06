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

/-! ### Decimal numbers -/

/-- The character of a digit. -/
def dig (d : Nat) : U8 := posU8 (48 + d)

/-- The decimal digits, least significant first (at least one). -/
def revD (n : Nat) : List U8 := dig (n % 10) :: (if n / 10 = 0 then [] else revD (n / 10))
termination_by n
decreasing_by omega

/-- The decimal digits, most significant first. -/
def decL (n : Nat) : List U8 := (revD n).reverse

/-- The value of a list of digit characters. -/
def valL (l : List U8) : Nat := l.foldl (fun a c => a * 10 + (c.val - 48)) 0

theorem dig_val (d : Nat) (h : d < 10) : (dig d).val = 48 + d := posU8_val _ (by omega)

theorem valL_append_single (l : List U8) (c : U8) : valL (l ++ [c]) = valL l * 10 + (c.val - 48) := by
  simp [valL, List.foldl_append]

theorem valL_decL : ∀ n, valL (decL n) = n := by
  intro n
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    rw [decL, revD]
    split
    · rename_i h0
      simp [valL, dig_val _ (Nat.mod_lt _ (by norm_num))]; omega
    · rename_i h0
      rw [List.reverse_cons, valL_append_single, ← decL, ih (n / 10) (by omega),
        dig_val _ (Nat.mod_lt _ (by norm_num))]
      omega

theorem revD_length (n k : Nat) (hk : 1 ≤ k) (h : n < 10 ^ k) : (revD n).length ≤ k := by
  induction k generalizing n with
  | zero => omega
  | succ k ih =>
    rw [revD]
    split
    · simp
    · rename_i h0
      have : n / 10 < 10 ^ k := by
        rw [Nat.div_lt_iff_lt_mul (by norm_num)]; rw [pow_succ] at h; exact h
      have hk1 : 1 ≤ k := by
        by_contra hk0
        have : k = 0 := by omega
        subst this; simp at this; omega
      have := ih (n / 10) hk1 this
      simp; omega

theorem decL_length (n k : Nat) (hk : 1 ≤ k) (h : n < 10 ^ k) : (decL n).length ≤ k := by
  rw [decL, List.length_reverse]; exact revD_length n k hk h

theorem decL_ne_nil (n : Nat) : decL n ≠ [] := by
  rw [decL, revD]; simp

/-- Every character of `decL n` is a digit. -/
theorem decL_digits (n : Nat) : ∀ c ∈ decL n, 48 ≤ c.val ∧ c.val ≤ 57 := by
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro c hc
    rw [decL, revD] at hc
    simp only [List.reverse_cons, List.mem_append, List.mem_singleton] at hc
    rcases hc with hc | hc
    · split at hc
      · simp at hc
      · exact ih (n / 10) (by omega) c (by rw [decL]; exact hc)
    · subst hc; rw [dig_val _ (Nat.mod_lt _ (by norm_num))]; omega

theorem dig_eq (x : U8) (d : Nat) (hd : d < 10) (h : x.val = 48 + d) : x = dig d :=
  UScalar.eq_of_val_eq (by rw [h, dig_val d hd])

theorem dec_loop0_spec (rev : alloc.vec.Vec U8) (m : Usize)
    (hr : rev.val.length + (if m.val = 0 then 0 else (revD m.val).length) ≤ Usize.max) :
    keyshare_core.text.decimal_loop0 rev m ⦃ r =>
      r.val = rev.val ++ (if m.val = 0 then [] else revD m.val) ⦄ := by
  unfold keyshare_core.text.decimal_loop0
  if h : m > 0#usize then
    simp only [h, ite_true]
    have hm : m.val ≠ 0 := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    have hrl : rev.val.length < Usize.max := by
      rw [if_neg hm, revD] at hr; simp at hr; omega
    step as ⟨r1, hr1⟩
    step as ⟨m1, hm1⟩
    have hc : i2 = dig (m.val % 10) := by
      apply dig_eq _ _ (Nat.mod_lt _ (by norm_num))
      rw [hi2]; simp [hi1, hi]; omega
    step with dec_loop0_spec r1 m1 (by
      rw [hr1, hm1]; rw [if_neg hm, revD] at hr; simp at hr ⊢; split <;> simp_all <;> omega)
      as ⟨r, hr'⟩
    rw [hr', hr1, hm1, if_neg hm, hc, List.append_assoc]
    conv_rhs => rw [revD]
    simp
  else
    simp only [h, ite_false, WP.spec_ok]
    have : m.val = 0 := by scalar_tac
    simp [this]
termination_by m.val
decreasing_by all_goals scalar_tac

theorem dec_loop1_spec (rev out : alloc.vec.Vec U8) (i : Usize) (hi : i.val ≤ rev.val.length)
    (ho : out.val.length + i.val ≤ Usize.max) :
    keyshare_core.text.decimal_loop1 rev out i ⦃ r => r.val = out.val ++ (rev.val.take i.val).reverse ⦄ := by
  unfold keyshare_core.text.decimal_loop1
  if h : i > 0#usize then
    simp only [h, ite_true]
    have hi0 : 0 < i.val := by scalar_tac
    step as ⟨i1, hi1⟩
    have : i1.val < rev.length := by simp; omega
    step as ⟨c, hc⟩
    step as ⟨o1, ho1⟩
    step with dec_loop1_spec rev o1 i1 (by omega) (by rw [ho1]; simp; omega) as ⟨r, hr⟩
    rw [hr, ho1, hc, List.append_assoc]
    congr 1
    have : i.val = i1.val + 1 := by omega
    rw [this, List.take_add_one, List.getElem?_eq_getElem (by omega), Option.toList_some,
      List.reverse_append]
    rfl
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = 0 := by scalar_tac
    simp [this]
termination_by i.val
decreasing_by all_goals scalar_tac

/-- **`decimal`** writes the decimal digits. -/
theorem decimal_spec (n : Usize) (hn : n.val < 10 ^ 12) :
    keyshare_core.text.decimal n ⦃ r => r.val = decL n.val ⦄ := by
  unfold keyshare_core.text.decimal
  have hlen := revD_length n.val 12 (by norm_num) hn
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  step as ⟨i2, hi2⟩
  have hc : i2 = dig (n.val % 10) := by
    apply dig_eq _ _ (Nat.mod_lt _ (by norm_num))
    rw [hi2]; simp [hi1, hi]; omega
  step as ⟨rv, hrv⟩
  step as ⟨m, hm⟩
  step with dec_loop0_spec rv m (by
    rw [hrv, hm]; simp
    split
    · scalar_tac
    · rw [revD] at hlen; simp at hlen; split at hlen <;> simp_all <;> scalar_tac) as ⟨rv1, hrv1⟩
  have hrv1' : rv1.val = revD n.val := by
    rw [hrv1, hrv, hm, hc]; conv_rhs => rw [revD]
    simp
  step with dec_loop1_spec rv1 (alloc.vec.Vec.new U8) (alloc.vec.Vec.len rv1) (le_of_eq (by simp))
    (by simp [hrv1']; scalar_tac) as ⟨r, hr⟩
  have hlv : (alloc.vec.Vec.len rv1).val = rv1.val.length := by simp
  rw [hr, hlv, List.take_length, hrv1']; simp [decL]

theorem valL_lt : ∀ l : List U8, (∀ c ∈ l, 48 ≤ c.val ∧ c.val ≤ 57) → valL l < 10 ^ l.length := by
  intro l
  induction l using List.reverseRecOn with
  | nil => simp [valL]
  | append_singleton l c ih =>
    intro h
    rw [valL_append_single]
    have h1 := ih (fun x hx => h x (by simp [hx]))
    have h2 := h c (by simp)
    simp [pow_succ]; omega

theorem valL_take_le (l : List U8) : ∀ j, valL (l.take j) ≤ valL l := by
  intro j
  induction h : l.length - j generalizing j with
  | zero => rw [List.take_of_length_le (by omega)]
  | succ d ih =>
    have hj : j < l.length := by omega
    have := ih (j + 1) (by omega)
    rw [List.take_add_one, List.getElem?_eq_getElem hj] at this
    simp only [Option.toList_some, valL_append_single] at this
    nlinarith

theorem parse_dec_loop_spec (s : Slice U8) (v : Usize) (i : Usize)
    (hd : ∀ c ∈ s.val, 48 ≤ c.val ∧ c.val ≤ 57) (hmax : valL s.val + 9 ≤ Usize.max)
    (hi : i.val ≤ s.val.length) (hv : v.val = valL (s.val.take i.val)) :
    keyshare_core.text.parse_decimal_loop s v i ⦃ r => ∃ w : Usize, r = some w ∧ w.val = valL s.val ⦄ := by
  unfold keyshare_core.text.parse_decimal_loop
  if h : i < Slice.len s then
    simp only [h, ite_true]
    have hil : i.val < s.val.length := by simp at h; scalar_tac
    step as ⟨c, hc⟩
    have hcd := hd c (by rw [hc]; exact List.getElem_mem _)
    have h1 : ¬ c < 48#u8 := by scalar_tac
    have h2 : ¬ c > 57#u8 := by scalar_tac
    simp only [h1, h2, ite_false]
    have hnext : valL (s.val.take (i.val + 1)) = v.val * 10 + (c.val - 48) := by
      rw [List.take_add_one, List.getElem?_eq_getElem hil, Option.toList_some, valL_append_single,
        ← hv, hc]
    have hle := valL_take_le s.val (i.val + 1)
    have hmx : core.num.Usize.MAX.val = Usize.max := by simp [core.num.Usize.MAX]
    step as ⟨i3, hi3⟩
    step as ⟨i4, hi4⟩
    have hvle : ¬ v > i4 := by
      have : v.val ≤ (Usize.max - 9) / 10 := by
        rw [Nat.le_div_iff_mul_le (by norm_num)]; omega
      have hi4v : i4.val = (Usize.max - 9) / 10 := by rw [hi4, hi3]
      scalar_tac
    simp only [hvle, ite_false]
    step with UScalar.mul_spec (x := v) (y := 10#usize) (by simp; scalar_tac) as ⟨i5, hi5⟩
    step as ⟨i6, hi6⟩
    step as ⟨i7, hi7⟩
    step as ⟨v1, hv1⟩
    step as ⟨i8, hi8⟩
    step with parse_dec_loop_spec s v1 i8 hd hmax (by omega) (by
      rw [hv1, hi5, hi7, hi8, hnext]; simp [hi6]) as ⟨r, w, hr, hw⟩
    exact ⟨w, hr, hw⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = s.val.length := by simp at h; scalar_tac
    exact ⟨v, rfl, by rw [hv, this, List.take_length]⟩
termination_by s.val.length - i.val
decreasing_by all_goals scalar_tac

/-- **Decimal round trip.** -/
theorem parse_decimal_decL (s : Slice U8) (n : Nat) (hn : n < 10 ^ 12) (hmax : n + 9 ≤ Usize.max)
    (hs : s.val = decL n) :
    keyshare_core.text.parse_decimal s ⦃ r => ∃ w : Usize, r = some w ∧ w.val = n ⦄ := by
  unfold keyshare_core.text.parse_decimal
  have hl := decL_length n 12 (by norm_num) hn
  have hne : ¬ s.val = [] := by rw [hs]; exact decL_ne_nil n
  step as ⟨b, hb⟩
  have hbf : b = false := by simpa [hne] using hb
  simp only [hbf, Bool.false_eq_true, ite_false]
  have h12 : ¬ Slice.len s > 12#usize := by simp [hs]; omega
  simp only [h12, ite_false]
  step with parse_dec_loop_spec s 0#usize 0#usize (by rw [hs]; exact decL_digits n)
    (by rw [hs, valL_decL]; exact hmax) (by simp) (by simp [valL]) as ⟨r, w, hr, hw⟩
  exact ⟨w, hr, by rw [hw, hs, valL_decL]⟩

/-! ### Words -/

/-- Whitespace: space, tab, newline, carriage return, vertical tab, form feed. -/
def isSp (c : U8) : Bool :=
  decide (c = 32#u8) || decide (c = 9#u8) || decide (c = 10#u8) || decide (c = 13#u8) ||
    decide (c = 11#u8) || decide (c = 12#u8)

/-- Upper case. -/
def up (c : U8) : U8 := if 97 ≤ c.val ∧ c.val ≤ 122 then posU8 (c.val - 32) else c

theorem is_space_spec (c : U8) : keyshare_core.text.is_space c ⦃ b => b = isSp c ⦄ := by
  unfold keyshare_core.text.is_space isSp
  by_cases h1 : c = 32#u8
  · subst h1; simp (config := {decide := true})
  by_cases h2 : c = 9#u8
  · subst h2; simp (config := {decide := true})
  by_cases h3 : c = 10#u8
  · subst h3; simp (config := {decide := true})
  by_cases h4 : c = 13#u8
  · subst h4; simp (config := {decide := true})
  by_cases h5 : c = 11#u8
  · subst h5; simp (config := {decide := true})
  simp [h1, h2, h3, h4, h5]

theorem upper_spec (c : U8) : keyshare_core.text.upper c ⦃ r => r = up c ⦄ := by
  unfold keyshare_core.text.upper up
  if h1 : c ≥ 97#u8 then
    simp only [h1, ite_true]
    if h2 : c ≤ 122#u8 then
      simp only [h2, ite_true]
      have : 97 ≤ c.val ∧ c.val ≤ 122 := by constructor <;> scalar_tac
      step as ⟨r, hr⟩
      rw [if_pos this]
      apply UScalar.eq_of_val_eq; rw [hr, posU8_val _ (by omega)]; try simp
    else
      simp only [h2, ite_false, WP.spec_ok]
      rw [if_neg (by intro h; apply h2; scalar_tac)]
  else
    simp only [h1, ite_false, WP.spec_ok]
    rw [if_neg (by intro h; apply h1; scalar_tac)]

/-- One step of splitting into words: (word bytes, word lengths, length of the
current word). -/
def wstep (st : List U8 × List Nat × Nat) (c : U8) : List U8 × List Nat × Nat :=
  if isSp c then (if st.2.2 > 0 then (st.1, st.2.1 ++ [st.2.2], 0) else st)
  else (st.1 ++ [up c], st.2.1, st.2.2 + 1)

/-- The words of a line, upper-cased: their bytes one after another, and their
lengths. -/
def wordsM (line : List U8) : List U8 × List Nat :=
  let st := line.foldl wstep ([], [], 0)
  (st.1, if st.2.2 > 0 then st.2.1 ++ [st.2.2] else st.2.1)

theorem words_loop_spec (line : Slice U8) (bytes : alloc.vec.Vec U8) (lens : alloc.vec.Vec Usize)
    (cur i : Usize) (hi : i.val ≤ line.val.length)
    (hb : bytes.val.length + (line.val.length - i.val) ≤ Usize.max)
    (hl : lens.val.length + (line.val.length - i.val) ≤ Usize.max)
    (hc : cur.val + (line.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.words_loop line bytes lens cur i ⦃ r =>
      (r.1.val, r.2.1.val.map (·.val), r.2.2.val) =
        (line.val.drop i.val).foldl wstep (bytes.val, lens.val.map (·.val), cur.val) ⦄ := by
  unfold keyshare_core.text.words_loop
  if h : i < Slice.len line then
    simp only [h, ite_true]
    have hil : i.val < line.val.length := by simp at h; scalar_tac
    step as ⟨c, hcv⟩
    step with is_space_spec c as ⟨b, hb'⟩
    have hdrop : line.val.drop i.val = c :: line.val.drop (i.val + 1) := by
      rw [List.drop_eq_getElem_cons hil, hcv]
    split
    · rename_i hsp
      have hs : isSp c = true := by rw [← hb']; exact hsp
      split
      · rename_i hcur
        have : lens.val.length < Usize.max := by omega
        step as ⟨lens2, hlens2⟩
        step as ⟨i3, hi3⟩
        step with words_loop_spec line bytes lens2 0#usize i3 (by omega) (by omega)
          (by rw [hlens2]; simp; omega) (by simp; omega) as ⟨r, hr⟩
        rw [hr, hdrop, List.foldl_cons, hi3]
        simp only [wstep, hs, ite_true]
        have : cur.val > 0 := by scalar_tac
        simp [this, hlens2]
      · rename_i hcur
        simp only [Aeneas.Std.bind_ok]
        step as ⟨i3, hi3⟩
        step with words_loop_spec line bytes lens cur i3 (by omega) (by omega) (by omega) (by omega)
          as ⟨r, hr⟩
        rw [hr, hdrop, List.foldl_cons, hi3]
        simp only [wstep, hs, ite_true]
        have : ¬ cur.val > 0 := by scalar_tac
        simp [this]
    · rename_i hsp
      have hs : isSp c = false := by simpa [hb'] using hsp
      step with upper_spec c as ⟨u, hu⟩
      have : bytes.val.length < Usize.max := by omega
      step as ⟨bytes2, hbytes2⟩
      step as ⟨cur2, hcur2⟩
      step as ⟨i3, hi3⟩
      step with words_loop_spec line bytes2 lens cur2 i3 (by omega) (by rw [hbytes2]; simp; omega)
        (by omega) (by omega) as ⟨r, hr⟩
      rw [hr, hdrop, List.foldl_cons, hi3]
      simp only [wstep, hs, Bool.false_eq_true, ite_false]
      simp [hbytes2, hcur2, hu]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : line.val.length ≤ i.val := by simp at h; scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by line.val.length - i.val
decreasing_by all_goals scalar_tac

theorem wfold_bound : ∀ (xs : List U8) (st : List U8 × List Nat × Nat),
    (xs.foldl wstep st).2.1.length + (xs.foldl wstep st).2.2 ≤ st.2.1.length + st.2.2 + xs.length := by
  intro xs
  induction xs with
  | nil => intro st; simp
  | cons c xs ih =>
    intro st
    rw [List.foldl_cons]
    have := ih (wstep st c)
    have hw : (wstep st c).2.1.length + (wstep st c).2.2 ≤ st.2.1.length + st.2.2 + 1 := by
      unfold wstep
      by_cases hs : isSp c
      · by_cases hc : st.2.2 > 0
        · simp only [hs, hc, ite_true]; simp
        · simp only [hs, hc, ite_true, ite_false]; omega
      · simp only [hs, Bool.false_eq_true, ite_false]; omega
    simp only [List.length_cons]; omega

/-- **`words`** splits a line into upper-cased words. -/
theorem words_spec (line : Slice U8) (h : 2 * line.val.length + 2 ≤ Usize.max) :
    keyshare_core.text.words line ⦃ r =>
      r.1.val = (wordsM line.val).1 ∧ r.2.val.map (·.val) = (wordsM line.val).2 ⦄ := by
  unfold keyshare_core.text.words
  step with words_loop_spec line (alloc.vec.Vec.new U8) (alloc.vec.Vec.new Usize) 0#usize 0#usize
    (by simp) (by simp <;> omega) (by simp <;> omega) (by simp <;> omega) as ⟨b, l, cur, hr⟩
  have hr' : (b.val, l.val.map (·.val), cur.val) = line.val.foldl wstep ([], [], 0) := by
    simpa using hr
  have hlen : l.val.length + cur.val ≤ line.val.length := by
    have hb := wfold_bound line.val ([], [], 0)
    rw [← hr'] at hb; simpa using hb
  simp only [wordsM]
  rw [← hr']
  split
  · rename_i hc
    have : l.val.length < Usize.max := by omega
    step as ⟨l1, hl1⟩
    have hcv : cur.val > 0 := by scalar_tac
    simp [hl1, hcv]
  · rename_i hc
    have hcv : ¬ cur.val > 0 := by scalar_tac
    simp [hcv]

/-! ### Checksums -/

section
variable {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)

/-- SHA-512 never fails and returns 64 bytes. -/
def HashOk : Prop := ∀ m, inst.sha512 hash m ⦃ d => d.val.length = 64 ⦄

theorem check20_spec (hh : HashOk inst hash) (msg : Slice U8) :
    keyshare_core.text.check20 inst hash msg ⦃ c => c.val < 2 ^ 20 ⦄ := by
  unfold keyshare_core.text.check20
  obtain ⟨d, hd, hdl⟩ := spec_ok (hh msg)
  rw [hd, Aeneas.Std.bind_ok]
  have h0 : 0 < d.length := by simp [hdl]
  have h1 : 1 < d.length := by simp [hdl]
  have h2 : 2 < d.length := by simp [hdl]
  step as ⟨a, ha⟩
  step as ⟨a1, ha1⟩
  step with UScalar.ShiftLeft_IScalar_spec a1 12#i32 (UScalar.size .U32) (by simp) (by simp) rfl
    as ⟨a2, ha2, _⟩
  step as ⟨b, hb⟩
  step as ⟨b1, hb1⟩
  step with UScalar.ShiftLeft_IScalar_spec b1 4#i32 (UScalar.size .U32) (by simp) (by simp) rfl
    as ⟨b2, hb2, _⟩
  step as ⟨ab, hab, _⟩
  step as ⟨c, hc⟩
  step as ⟨c1, hc1⟩
  step with UScalar.ShiftRight_IScalar_spec c1 4#i32 (by simp) (by simp) as ⟨c2, hc2, _⟩
  simp only [WP.spec_ok, UScalar.val_or]
  have ha1v : a1.val < 256 := by rw [ha1]; simp; have := a.hBounds; simp at this; omega
  have hb1v : b1.val < 256 := by rw [hb1]; simp; have := b.hBounds; simp at this; omega
  have hc1v : c1.val < 256 := by rw [hc1]; simp; have := c.hBounds; simp at this; omega
  have hA : a2.val < 2 ^ 20 := by
    rw [ha2]; simp [UScalar.size_UScalarTyU32, U32_size, Nat.shiftLeft_eq]; omega
  have hB : b2.val < 2 ^ 20 := by
    rw [hb2]; simp [UScalar.size_UScalarTyU32, U32_size, Nat.shiftLeft_eq]; omega
  have hC : c2.val < 2 ^ 20 := by
    rw [hc2]; simp [Nat.shiftRight_eq_div_pow]; omega
  have hAB : ab.val < 2 ^ 20 := by
    rw [hab]; simp only [UScalar.val_or]; exact Nat.or_lt_two_pow hA hB
  exact Nat.or_lt_two_pow hAB hC

theorem line_check_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (index : Usize)
    (line : Slice U8) (hid : h.id.val.length ≤ 100) (hl : line.val.length ≤ 100) :
    keyshare_core.text.line_check inst hash h index line ⦃ c => c.val < 2 ^ 20 ⦄ := by
  unfold keyshare_core.text.line_check
  step as ⟨sl, hsl⟩
  step with t_from_bytes_spec as ⟨m0, hm0⟩
  have hm0l : m0.val.length = 17 := by rw [hm0, hsl, Array.val_to_slice, Array.make_val]; rfl
  step with t_append_spec m0 (alloc.vec.Vec.deref h.id) (by simp [deref_val, hm0l]; scalar_tac)
    as ⟨m1, hm1⟩
  have hm1l : m1.val.length ≤ 117 := by rw [hm1]; simp [deref_val, hm0l]; omega
  have hpush2 : (if h.share then (do
      let msg3 ← alloc.vec.Vec.push m1 83#u8
      alloc.vec.Vec.push msg3 h.x) else (do
      let msg3 ← alloc.vec.Vec.push m1 67#u8
      alloc.vec.Vec.push msg3 0#u8)) ⦃ m2 => m2.val.length = m1.val.length + 2 ⦄ := by
    have : m1.val.length + 2 < Usize.max := by scalar_tac
    split
    · step as ⟨a, ha⟩
      have : a.val.length < Usize.max := by rw [ha]; simp; omega
      step as ⟨b, hb⟩
      rw [hb, ha]; simp
    · step as ⟨a, ha⟩
      have : a.val.length < Usize.max := by rw [ha]; simp; omega
      step as ⟨b, hb⟩
      rw [hb, ha]; simp
  step with hpush2 as ⟨m2, hm2⟩
  step as ⟨i, hi⟩
  step with UScalar.ShiftRight_IScalar_spec i 24#i32 (by simp) (by simp) as ⟨i1, _, _⟩
  step as ⟨i2, _⟩
  have : m2.val.length < Usize.max := by scalar_tac
  step as ⟨m3, hm3⟩
  step with UScalar.ShiftRight_IScalar_spec i 16#i32 (by simp) (by simp) as ⟨i3, _, _⟩
  step as ⟨i4, _⟩
  have : m3.val.length < Usize.max := by rw [hm3]; simp; scalar_tac
  step as ⟨m4, hm4⟩
  step with UScalar.ShiftRight_IScalar_spec i 8#i32 (by simp) (by simp) as ⟨i5, _, _⟩
  step as ⟨i6, _⟩
  have : m4.val.length < Usize.max := by rw [hm4, hm3]; simp; scalar_tac
  step as ⟨m5, hm5⟩
  step as ⟨i7, _⟩
  have : m5.val.length < Usize.max := by rw [hm5, hm4, hm3]; simp; scalar_tac
  step as ⟨m6, hm6⟩
  step with t_append_spec m6 line (by rw [hm6, hm5, hm4, hm3]; simp; scalar_tac) as ⟨m7, hm7⟩
  step with check20_spec inst hash hh as ⟨c, hc⟩
  exact hc

theorem pad_loop_spec (width : Usize) (out : alloc.vec.Vec U8) (i : Usize)
    (ho : out.val.length + (width.val - i.val) ≤ Usize.max) :
    keyshare_core.text.render_line_loop0 width out i ⦃ r =>
      r.val = out.val ++ List.replicate (width.val - i.val) 32#u8 ⦄ := by
  unfold keyshare_core.text.render_line_loop0
  if h : i < width then
    simp only [h, ite_true]
    have : out.val.length < Usize.max := by scalar_tac
    step as ⟨o1, ho1⟩
    step as ⟨i1, hi1⟩
    step with pad_loop_spec width o1 i1 (by rw [ho1]; simp; scalar_tac) as ⟨r, hr⟩
    rw [hr, ho1, hi1, List.append_assoc]
    congr 1
    rw [show width.val - i.val = (width.val - (i.val + 1)) + 1 by scalar_tac, List.replicate_succ]
    rfl
  else
    simp only [h, ite_false, WP.spec_ok]
    have : width.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by width.val - i.val
decreasing_by all_goals scalar_tac

/-- The characters in groups of 4, each group preceded by a space. -/
def grpL (cs : List U8) (j : Nat) : List U8 :=
  (List.range' j (cs.length - j)).flatMap (fun j => (if j % 4 = 0 then [32#u8] else []) ++ [cs.getD j 0#u8])

theorem groups_loop_spec (out chars : alloc.vec.Vec U8) (j : Usize) (hj : j.val ≤ chars.val.length)
    (ho : out.val.length + 2 * (chars.val.length - j.val) ≤ Usize.max) :
    keyshare_core.text.render_line_loop1 out chars j ⦃ r => r.val = out.val ++ grpL chars.val j.val ⦄ := by
  unfold keyshare_core.text.render_line_loop1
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

/-- A rendered numbered line: padding, the number, the characters in groups,
two spaces, the checksum characters. -/
def lineL (total index : Nat) (line : List U8) (c : Nat) : List U8 :=
  List.replicate ((decL total).length - (decL (index + 1)).length) 32#u8 ++ decL (index + 1) ++ [32#u8] ++
    grpL (b32L line) 0 ++ [32#u8, 32#u8] ++ enc20L c

theorem render_line_spec (hh : HashOk inst hash) (h : keyshare_core.text.Header) (index : Usize)
    (line : Slice U8) (hk : 0 < h.k.val) (hkp : h.k.val + h.p.val ≤ 255)
    (hsz : 256 * (h.bytes.val + 20) ≤ Usize.max)
    (htot : KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val < 10 ^ 11)
    (hi : index.val < KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val)
    (hl : line.val.length = 20) (hid : h.id.val.length ≤ 100) :
    keyshare_core.text.render_line inst hash h index line ⦃ r =>
      ∃ c : U32, keyshare_core.text.line_check inst hash h index line = ok c ∧ c.val < 2 ^ 20 ∧
        r.val = lineL (KeyshareSpec.totalLines h.bytes.val h.k.val h.p.val) index.val line.val c.val ⦄ := by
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
  step with b32_encode_spec line (by rw [hl]; scalar_tac) as ⟨chars, hchars⟩
  have hcl : chars.val.length = 32 := by rw [hchars]; exact b32L_length 4 line.val (by omega)
  step with groups_loop_spec o2 chars 0#usize (by simp) (by
    rw [ho2, ho1, ho]; simp [deref_val, hcl]; scalar_tac) as ⟨o3, ho3⟩
  have hgl : (grpL chars.val 0).length = 40 := by
    rw [hchars]; unfold grpL; rw [b32L_length 4 line.val (by omega)]
    simp [List.length_flatMap]; decide
  have : o3.val.length < Usize.max := by simp [ho3, hgl, ho2, ho1, ho, deref_val]; scalar_tac
  step as ⟨o4, ho4⟩
  have : o4.val.length < Usize.max := by simp [ho4, ho3, hgl, ho2, ho1, ho, deref_val]; scalar_tac
  step as ⟨o5, ho5⟩
  obtain ⟨c, hcr, hcv⟩ := spec_ok (line_check_spec inst hash hh h index line hid (by omega))
  rw [hcr, Aeneas.Std.bind_ok]
  step with encode20_spec c as ⟨e, he⟩
  step with t_append_spec o5 (alloc.vec.Vec.deref e) (by
    simp [ho5, ho4, ho3, hgl, ho2, ho1, ho, deref_val, he, enc20L]; scalar_tac)
    as ⟨r, hr⟩
  refine ⟨hcv, ?_⟩
  simp [hr, ho5, ho4, ho3, ho2, ho1, ho, deref_val, he, hnum, hchars, lineL, hv, htotv, hi1]

end

/-! ### Words of a rendered line -/

/-- A character that is not whitespace and is its own upper case. -/
def good (c : U8) : Prop := isSp c = false ∧ up c = c

theorem good_of_range (c : U8) (h1 : 33 ≤ c.val) (h2 : c.val < 97) : good c := by
  refine ⟨?_, ?_⟩
  · unfold isSp
    have : ∀ v : U8, v.val = 32 ∨ v.val = 9 ∨ v.val = 10 ∨ v.val = 13 ∨ v.val = 11 ∨ v.val = 12 →
        c ≠ v := by intro v hv h; subst h; omega
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]
    refine ⟨⟨⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩ <;> (apply this; simp)
  · unfold up; rw [if_neg (by omega)]

theorem chr_good (d : Nat) : good (chr d) := by
  have := chr_props ⟨d % 32, Nat.mod_lt _ (by norm_num)⟩
  simp only [chr_mod] at this
  exact good_of_range _ (by omega) this.1

theorem dig_good (d : Nat) (hd : d < 10) : good (dig d) := by
  apply good_of_range <;> rw [dig_val d hd] <;> omega

theorem b32L_chr : ∀ (l : List U8), ∀ c ∈ b32L l, ∃ d, c = chr d := by
  intro l
  induction h : l.length using Nat.strong_induction_on generalizing l with
  | _ n ih =>
    intro c hc
    rw [b32L] at hc
    split at hc
    · rcases List.mem_append.mp hc with hc | hc
      · simp only [grpChars, List.mem_map] at hc
        obtain ⟨j, -, rfl⟩ := hc
        exact ⟨_, rfl⟩
      · exact ih (l.drop 5).length (by simp; omega) (l.drop 5) rfl c hc
    · simp at hc

theorem enc20L_chr (W : Nat) : ∀ c ∈ enc20L W, ∃ d, c = chr d := by
  intro c hc; simp only [enc20L, List.mem_map] at hc; obtain ⟨j, -, rfl⟩ := hc; exact ⟨_, rfl⟩

theorem decL_good (n : Nat) : ∀ c ∈ decL n, good c := by
  intro c hc
  have := decL_digits n c hc
  exact good_of_range c (by omega) (by omega)

theorem fold_tok (t : List U8) (ht : ∀ c ∈ t, good c) :
    ∀ (b : List U8) (l : List Nat) (cur : Nat),
      t.foldl wstep (b, l, cur) = (b ++ t, l, cur + t.length) := by
  induction t with
  | nil => intro b l cur; simp
  | cons c t ih =>
    intro b l cur
    rw [List.foldl_cons]
    obtain ⟨hs, hu⟩ := ht c (by simp)
    have : wstep (b, l, cur) c = (b ++ [c], l, cur + 1) := by simp [wstep, hs, hu]
    rw [this, ih (fun x hx => ht x (by simp [hx]))]
    simp; omega

theorem isSp32 : isSp 32#u8 = true := by simp [isSp]

theorem fold_sp (b : List U8) (l : List Nat) (cur : Nat) :
    [32#u8].foldl wstep (b, l, cur) = if cur > 0 then (b, l ++ [cur], 0) else (b, l, cur) := by
  simp [wstep, isSp32]

theorem fold_sps (n : Nat) (b : List U8) (l : List Nat) :
    (List.replicate n 32#u8).foldl wstep (b, l, 0) = (b, l, 0) := by
  induction n with
  | zero => simp
  | succ n ih => rw [List.replicate_succ, List.foldl_cons]; simp [wstep, isSp32, ih]

theorem grpL_step (cs : List U8) (j : Nat) (hj : j % 4 = 0) (hl : j + 4 ≤ cs.length) :
    grpL cs j = [32#u8] ++ (cs.drop j).take 4 ++ grpL cs (j + 4) := by
  unfold grpL
  rw [show cs.length - j = (cs.length - (j + 4)) + 1 + 1 + 1 + 1 by omega]
  simp only [List.range'_succ, List.flatMap_cons]
  have h1 : (j + 1) % 4 ≠ 0 := by omega
  have h2 : (j + 1 + 1) % 4 ≠ 0 := by omega
  have h3 : (j + 1 + 1 + 1) % 4 ≠ 0 := by omega
  simp only [hj, h1, h2, h3, ite_true, ite_false]
  rw [show cs.length - (j + 4) = cs.length - (j + 1 + 1 + 1 + 1) by omega]
  have e : (cs.drop j).take 4 = [cs.getD j 0#u8, cs.getD (j + 1) 0#u8, cs.getD (j + 2) 0#u8,
      cs.getD (j + 3) 0#u8] := by
    rw [List.getD_eq_getElem _ _ (show j < cs.length by omega),
      List.getD_eq_getElem _ _ (show j + 1 < cs.length by omega),
      List.getD_eq_getElem _ _ (show j + 2 < cs.length by omega),
      List.getD_eq_getElem _ _ (show j + 3 < cs.length by omega)]
    apply List.ext_getElem
    · simp; omega
    intro i h1 h2
    have : i < 4 := by simpa using h2
    interval_cases i <;> simp
  rw [e]
  simp [Nat.add_assoc]

theorem grpL_end (cs : List U8) (j : Nat) (h : cs.length ≤ j) : grpL cs j = [] := by
  simp [grpL, show cs.length - j = 0 by omega]

theorem fold_grp (cs : List U8) (hl : cs.length = 32) (hg : ∀ c ∈ cs, good c) :
    ∀ m k, k + m = 8 → 0 < m → ∀ (b : List U8) (l : List Nat),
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
      have hk8 : k = 7 := by omega
      subst hk8
      rw [grpL_end cs (4 * 7 + 4) (by omega)]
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

/-- **The words of a rendered line**: the number, the 32 data characters in 8
groups, and the 4 checksum characters. -/
theorem wordsM_lineL (total index : Nat) (line : List U8) (c : Nat) (hl : line.length = 20) :
    wordsM (lineL total index line c) =
      (decL (index + 1) ++ b32L line ++ enc20L c, [(decL (index + 1)).length] ++ List.replicate 9 4) := by
  have hcs : (b32L line).length = 32 := b32L_length 4 line (by omega)
  have hgood : ∀ x ∈ b32L line, good x := by
    intro x hx; obtain ⟨d, rfl⟩ := b32L_chr line x hx; exact chr_good d
  have hgood2 : ∀ x ∈ enc20L c, good x := by
    intro x hx; obtain ⟨d, rfl⟩ := enc20L_chr c x hx; exact chr_good d
  have hnum : 0 < (decL (index + 1)).length := by
    have := decL_ne_nil (index + 1); exact List.length_pos_iff.mpr this
  unfold wordsM lineL
  simp only [List.foldl_append, fold_sps, fold_tok _ (decL_good _), fold_sp]
  simp only [List.nil_append, Nat.zero_add, hnum, ite_true]
  have hg := fold_grp (b32L line) hcs hgood 8 0 (by norm_num) (by norm_num) (decL (index + 1))
    [(decL (index + 1)).length]
  simp only [Nat.mul_zero, List.drop_zero, Nat.zero_add] at hg
  rw [grpL_step (b32L line) 0 (by norm_num) (by omega), List.append_assoc, List.foldl_append, fold_sp]
  simp only [show ¬ (0 : Nat) > 0 by norm_num, ite_false, List.drop_zero, Nat.zero_add]
  rw [hg]
  have h32 : [32#u8, 32#u8] = [32#u8] ++ [32#u8] := rfl
  rw [h32, List.foldl_append, fold_sp, fold_sp]
  simp only [show (4 : Nat) > 0 by norm_num, ite_true, show ¬ (0 : Nat) > 0 by norm_num, ite_false]
  rw [fold_tok _ hgood2]
  have hc4 : (enc20L c).length = 4 := by simp [enc20L]
  simp [hc4, List.replicate_succ]

/-! ### Parsing a rendered line -/

theorem deref_val_any {α : Type} (l : alloc.vec.Vec α) : (alloc.vec.Vec.deref l).val = l.val := by
  simp [alloc.vec.Vec.deref]

theorem ln_loop0_stop (ws : Slice U8) (e : Usize) (he : 0 < e.val) (hl : e.val ≤ ws.val.length)
    (hc : 48 ≤ (ws.val.getD (e.val - 1) 0#u8).val ∧ (ws.val.getD (e.val - 1) 0#u8).val ≤ 57) :
    keyshare_core.text.line_number_loop0 ws e ⦃ r => r = e ⦄ := by
  unfold keyshare_core.text.line_number_loop0
  have h0 : e > 0#usize := by scalar_tac
  simp only [h0, ite_true]
  step as ⟨i, hi⟩
  have hiv : ws.val.getD (e.val - 1) 0#u8 = ws.val[i.val]'(by simp at *; omega) := by
    rw [List.getD_eq_getElem _ _ (by omega)]; simp [hi]
  step as ⟨c, hcv⟩
  have hc' : 48 ≤ c.val ∧ c.val ≤ 57 := by rw [hcv, ← hiv]; exact hc
  have h58 : c ≠ 58#u8 := by intro h; rw [h] at hc'; simp at hc'
  simp only [h58, ite_false]
  step as ⟨c2, hc2⟩
  have hc2' : 48 ≤ c2.val ∧ c2.val ≤ 57 := by rw [hc2, ← hiv]; exact hc
  have h46 : c2 ≠ 46#u8 := by intro h; rw [h] at hc2'; simp at hc2'
  simp [h46]

theorem ln_loop1_spec (ws : Slice U8) (e : Usize) (digits : Bool) (i : Usize) (hi : i.val ≤ e.val)
    (he : e.val ≤ ws.val.length) (hd : ∀ j, i.val ≤ j → j < e.val →
      48 ≤ (ws.val.getD j 0#u8).val ∧ (ws.val.getD j 0#u8).val ≤ 57) :
    keyshare_core.text.line_number_loop1 ws e digits i ⦃ r => r = digits ⦄ := by
  unfold keyshare_core.text.line_number_loop1
  if h : i < e then
    simp only [h, ite_true]
    have hie : i.val < e.val := by scalar_tac
    step as ⟨c, hc⟩
    have hcd := hd i.val le_rfl hie
    rw [List.getD_eq_getElem _ _ (by omega), ← hc] at hcd
    have h1 : ¬ c < 48#u8 := by scalar_tac
    have h2 : ¬ c > 57#u8 := by scalar_tac
    simp only [h1, h2, ite_false, Aeneas.Std.bind_ok]
    step as ⟨i2, hi2⟩
    step with ln_loop1_spec ws e digits i2 (by omega) he (fun j h1 h2 => hd j (by omega) h2) as ⟨r, hr⟩
    exact hr
  else
    simp [h]
termination_by e.val - i.val
decreasing_by all_goals scalar_tac

theorem ln_loop2_spec (ws : Slice U8) (e : Usize) (d : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ e.val) (he : e.val ≤ ws.val.length) (hd : d.val = ws.val.take i.val) :
    keyshare_core.text.line_number_loop2 ws e d i ⦃ r => r.val = ws.val.take e.val ⦄ := by
  unfold keyshare_core.text.line_number_loop2
  if h : i < e then
    simp only [h, ite_true]
    have hie : i.val < e.val := by scalar_tac
    step as ⟨c, hc⟩
    have : d.val.length < Usize.max := by rw [hd]; simp; scalar_tac
    step as ⟨d1, hd1⟩
    step as ⟨i2, hi2⟩
    step with ln_loop2_spec ws e d1 i2 (by omega) he (by
      rw [hd1, hd, hi2, List.take_add_one, List.getElem?_eq_getElem (by omega), hc]; rfl) as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = e.val := by scalar_tac
    rw [hd, this]
termination_by e.val - i.val
decreasing_by all_goals scalar_tac

/-- The number of a rendered line is read back. -/
theorem line_number_spec (ws : Slice U8) (lens : Slice Usize) (n : Nat) (rest : List U8)
    (hws : ws.val = decL n ++ rest) (hl0 : lens.val.length ≥ 2)
    (hl : (lens.val.getD 0 0#usize).val = (decL n).length)
    (hn : n < 10 ^ 12) (hmax : n + 9 ≤ Usize.max) :
    keyshare_core.text.line_number ws lens ⦃ r =>
      (∃ w : Usize, r.1 = some w ∧ w.val = n) ∧ r.2.val = (decL n).length ⦄ := by
  unfold keyshare_core.text.line_number
  have hlen2 : ¬ Slice.len lens < 2#usize := by simp; omega
  simp only [hlen2, ite_false]
  have hdl := decL_length n 12 (by norm_num) hn
  have hne := decL_ne_nil n
  have hpos : 0 < (decL n).length := List.length_pos_iff.mpr hne
  have : 0 < lens.length := by simp; omega
  step as ⟨e, he⟩
  have hev : e.val = (decL n).length := by
    rw [he, ← hl, List.getD_eq_getElem _ _ (by omega)]
  have hdig : ∀ j, j < (decL n).length → 48 ≤ (ws.val.getD j 0#u8).val ∧ (ws.val.getD j 0#u8).val ≤ 57 := by
    intro j hj
    rw [hws, List.getD_eq_getElem _ _ (by simp; omega), List.getElem_append_left hj]
    exact decL_digits n _ (List.getElem_mem _)
  step with ln_loop0_stop ws e (by omega) (by rw [hws, hev]; simp) (by rw [hev]; exact hdig _ (by omega))
    as ⟨e1, he1⟩
  subst e1
  have he0 : ¬ e = 0#usize := by
    intro h
    have h' : e.val = 0 := by rw [h]; rfl
    omega
  simp only [he0, ite_false]
  step with ln_loop1_spec ws e true 0#usize (by simp) (by rw [hws, hev]; simp)
    (fun j _ h2 => hdig j (by omega)) as ⟨dg, hdg⟩
  subst dg
  simp only [ite_true]
  step with ln_loop2_spec ws e (alloc.vec.Vec.new U8) 0#usize (by simp) (by rw [hws, hev]; simp)
    (by simp) as ⟨d, hd⟩
  step with parse_decimal_decL (alloc.vec.Vec.deref d) n hn hmax (by
    rw [deref_val, hd, hws, hev, List.take_left' rfl]) as ⟨o, w, ho, hw⟩
  step as ⟨i1, hi1⟩
  refine ⟨⟨w, ho, hw⟩, ?_⟩
  rw [hi1, ← hev, he]

theorem strip_loop_spec (ws : Slice U8) (chars : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ ws.val.length) (hc : chars.val.length + (ws.val.length - i.val) ≤ Usize.max) :
    keyshare_core.text.strip_hyphens_loop ws chars i ⦃ r =>
      r.val = chars.val ++ (ws.val.drop i.val).filter (fun c => c != 45#u8) ⦄ := by
  unfold keyshare_core.text.strip_hyphens_loop
  if h : i < Slice.len ws then
    simp only [h, ite_true]
    have hil : i.val < ws.val.length := by simp at h; scalar_tac
    step as ⟨c, hcv⟩
    have hdrop : ws.val.drop i.val = c :: ws.val.drop (i.val + 1) := by
      rw [List.drop_eq_getElem_cons hil, hcv]
    have hstep : (if c != 45#u8 then alloc.vec.Vec.push chars c else ok chars) ⦃ c1 =>
        c1.val = chars.val ++ (if c != 45#u8 then [c] else []) ⦄ := by
      split
      · have : chars.val.length < Usize.max := by omega
        step as ⟨c1, hc1⟩
        rename_i hne
        simp [hc1, hne]
      · rename_i hne
        simp [hne]
    step with hstep as ⟨c1, hc1⟩
    step as ⟨i3, hi3⟩
    step with strip_loop_spec ws c1 i3 (by omega) (by rw [hc1]; split <;> simp <;> omega) as ⟨r, hr⟩
    rw [hr, hc1, hi3, hdrop, List.filter_cons, List.append_assoc]
    split <;> simp_all
  else
    simp only [h, ite_false, WP.spec_ok]
    have : ws.val.length ≤ i.val := by simp at h; scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by ws.val.length - i.val
decreasing_by all_goals scalar_tac

theorem slice_of_loop_spec (sl : Slice U8) (start len : Usize) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ len.val) (hb : start.val + len.val ≤ sl.val.length)
    (hv : v.val = (sl.val.drop start.val).take i.val) :
    keyshare_core.text.slice_of_loop sl start len v i ⦃ r => r.val = (sl.val.drop start.val).take len.val ⦄ := by
  unfold keyshare_core.text.slice_of_loop
  if h : i < len then
    simp only [h, ite_true]
    have hil : i.val < len.val := by scalar_tac
    have hbl : sl.val.length ≤ Usize.max := by scalar_tac
    step as ⟨j, hj⟩
    step as ⟨a, ha⟩
    have : v.val.length < Usize.max := by rw [hv]; simp; omega
    step as ⟨v1, hv1⟩
    step as ⟨i3, hi3⟩
    step with slice_of_loop_spec sl start len v1 i3 (by omega) hb (by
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

theorem good_no_hyphen (c : U8) (h : 48 ≤ c.val) : (c != 45#u8) = true := by
  simp only [bne_iff_ne, ne_eq]; intro h'; rw [h'] at h; simp at h

theorem chr_ge48 (d : Nat) : 48 ≤ (chr d).val := by
  have := chr_props ⟨d % 32, Nat.mod_lt _ (by norm_num)⟩
  simp only [chr_mod] at this; exact this.2.2.2.2

/-- **A rendered line parses back** to its number, its 20 bytes and its
checksum. -/
theorem parse_line_lineL (input : Slice U8) (total index : Nat) (line : List U8) (c : Nat)
    (hl : line.length = 20) (hc : c < 2 ^ 20) (hidx : index + 1 < 10 ^ 12)
    (hmax : index + 1 + 9 ≤ Usize.max) (hin : input.val = lineL total index line c)
    (hsz : 2 * input.val.length + 2 ≤ Usize.max) :
    keyshare_core.text.parse_line input ⦃ r => ∃ pl, r = some pl ∧
      (∃ w : Usize, pl.number = some w ∧ w.val = index + 1) ∧ pl.line.val = line ∧ pl.check.val = c ⦄ := by
  unfold keyshare_core.text.parse_line
  have hwm := wordsM_lineL total index line c hl
  rw [← hin] at hwm
  step with words_spec input hsz as ⟨ws, lens, hws, hlens⟩
  rw [hwm] at hws hlens
  simp only at hws hlens
  have hll : lens.val.length = 10 := by
    have := congrArg List.length hlens; simp at this; omega
  step as ⟨b, hb⟩
  have hbf : b = false := by
    have hne : lens.val ≠ [] := by intro h; rw [h] at hll; simp at hll
    simpa [hne] using hb
  simp only [hbf, Bool.false_eq_true, ite_false]
  have hl0 : (lens.val.getD 0 0#usize).val = (decL (index + 1)).length := by
    have := congrArg (fun l => l.getD 0 0) hlens
    rw [List.getD_eq_getElem _ _ (by omega)]
    rw [List.getD_eq_getElem _ _ (by simp; omega), List.getElem_map] at this
    simpa using this
  step with line_number_spec (alloc.vec.Vec.deref ws) (alloc.vec.Vec.deref lens) (index + 1)
    (b32L line ++ enc20L c) (by rw [deref_val, hws, List.append_assoc]) (by rw [deref_val_any, hll]; omega)
    (by rw [deref_val_any]; exact hl0) hidx hmax as ⟨num, skip, w, hw1, hw2, hskip⟩
  have hgood : ∀ x ∈ b32L line ++ enc20L c, 48 ≤ x.val := by
    intro x hx
    rcases List.mem_append.mp hx with hx | hx
    · obtain ⟨d, rfl⟩ := b32L_chr line x hx; exact chr_ge48 d
    · obtain ⟨d, rfl⟩ := enc20L_chr c x hx; exact chr_ge48 d
  have hcs : (b32L line).length = 32 := b32L_length 4 line (by omega)
  have hel : (enc20L c).length = 4 := by simp [enc20L]
  step with strip_loop_spec (alloc.vec.Vec.deref ws) (alloc.vec.Vec.new U8) skip
    (by simp [deref_val, hws, hskip]) (by simp; scalar_tac) as ⟨chars, hchars⟩
  have hcv : chars.val = b32L line ++ enc20L c := by
    rw [hchars, deref_val, hws, hskip, List.append_assoc, List.drop_left' rfl]
    simp only [alloc.vec.Vec.new, List.nil_append]
    rw [List.filter_eq_self.mpr (fun x hx => good_no_hyphen x (hgood x hx))]
    rfl
  have h36 : ¬ (alloc.vec.Vec.len chars != 36#usize) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; simp [hcv, hcs, hel]
  -- The number is followed by 36 characters, so parse_line keeps it as the
  -- number (the data-only reading applies only when 36 don't follow).
  have hsk : skip > 0#usize := by
    have : 0 < (decL (index + 1)).length := List.length_pos_iff.mpr (decL_ne_nil _)
    scalar_tac
  simp only [hsk, ite_true, h36, Bool.false_eq_true, ite_false]
  simp only [bind_ok]
  simp only [h36, Bool.false_eq_true, ite_false]
  step with slice_of_loop_spec (alloc.vec.Vec.deref chars) 0#usize 32#usize (alloc.vec.Vec.new U8)
    0#usize (by simp) (by simp [deref_val, hcv, hcs, hel]) (by simp) as ⟨body, hbody⟩
  step with slice_of_loop_spec (alloc.vec.Vec.deref chars) 32#usize 4#usize (alloc.vec.Vec.new U8)
    0#usize (by simp) (by simp [deref_val, hcv, hcs, hel]) (by simp) as ⟨tail, htail⟩
  have hbv : body.val = b32L line := by
    rw [hbody, deref_val, hcv]; simp [List.take_left' hcs]
  have htv : tail.val = enc20L c := by
    rw [htail, deref_val, hcv]; simp [List.drop_left' hcs, List.take_of_length_le, hel]
  step with b32_decode_b32L (alloc.vec.Vec.deref body) line (by rw [deref_val, hbv]) (by omega)
    (by scalar_tac) as ⟨o, l, ho, hl'⟩
  subst ho
  simp only
  step with decode20_enc20 (alloc.vec.Vec.deref tail) c hc (by rw [deref_val, htv]) as ⟨o1, cc, ho1, hcc⟩
  subst ho1
  simp only [WP.spec_ok]
  exact ⟨_, rfl, ⟨w, hw1, hw2⟩, hl', hcc⟩

end KeyshareCode
