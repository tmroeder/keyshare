/-
  `container`: the KSC2 format. With any AES-256 block function and any
  HMAC-SHA512 (each returning blocks of the right length), `open` undoes
  `seal`, and anything `open` accepts is exactly what `seal` produces for its
  plaintext, id and IV.
-/
import CodeProofs.Fec

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

section
variable {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)

/-! ### Byte-list helpers -/

theorem from_bytes_loop_spec (bytes : Slice U8) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ bytes.val.length) (hv : v.val.length + (bytes.val.length - i.val) ≤ Usize.max) :
    keyshare_core.container.from_bytes_loop bytes v i ⦃ r => r.val = v.val ++ bytes.val.drop i.val ⦄ := by
  unfold keyshare_core.container.from_bytes_loop
  if h : i < Slice.len bytes then
    simp only [h, ite_true]
    have hil : i.val < bytes.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨v1, hv1⟩
    step as ⟨i1, hi1⟩
    step with from_bytes_loop_spec bytes v1 i1 (by omega)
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

theorem from_bytes_spec (bytes : Slice U8) :
    keyshare_core.container.from_bytes bytes ⦃ r => r.val = bytes.val ⦄ := by
  unfold keyshare_core.container.from_bytes
  step with from_bytes_loop_spec bytes (alloc.vec.Vec.new U8) 0#usize (by simp)
    (by simp) as ⟨r, hr⟩
  simpa using hr

theorem concat_loop_spec (b : Slice U8) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ b.val.length) (hv : v.val.length + (b.val.length - i.val) ≤ Usize.max) :
    keyshare_core.container.concat_loop b v i ⦃ r => r.val = v.val ++ b.val.drop i.val ⦄ := by
  unfold keyshare_core.container.concat_loop
  if h : i < Slice.len b then
    simp only [h, ite_true]
    have hil : i.val < b.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨v1, hv1⟩
    step as ⟨i1, hi1⟩
    step with concat_loop_spec b v1 i1 (by omega)
      (by simp only [hv1, List.length_append, List.length_singleton]; omega) as ⟨r, hr⟩
    rw [hr, hv1, hi1, ha]
    simp only [List.append_assoc, List.cons_append, List.nil_append]
    congr 1
    conv_rhs => rw [List.drop_eq_getElem_cons hil]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : b.val.length ≤ i.val := by scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by b.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

theorem concat_spec (a b : Slice U8) (h : a.val.length + b.val.length ≤ Usize.max) :
    keyshare_core.container.concat a b ⦃ r => r.val = a.val ++ b.val ⦄ := by
  unfold keyshare_core.container.concat
  step with from_bytes_spec a as ⟨v, hv⟩
  step with concat_loop_spec b v 0#usize (by simp) (by simp [hv]; omega) as ⟨r, hr⟩
  rw [hr, hv]; simp

theorem sub_loop_spec (bytes : Slice U8) (start len : Usize) (v : alloc.vec.Vec U8) (i : Usize)
    (hi : i.val ≤ len.val) (hb : start.val + len.val ≤ bytes.val.length)
    (hv : v.val = (bytes.val.drop start.val).take i.val) :
    keyshare_core.container.sub_loop bytes start len v i ⦃ r =>
      r.val = (bytes.val.drop start.val).take len.val ⦄ := by
  unfold keyshare_core.container.sub_loop
  if h : i < len then
    simp only [h, ite_true]
    have hil : i.val < len.val := by scalar_tac
    have hbl : bytes.val.length ≤ Usize.max := by scalar_tac
    step as ⟨j, hj⟩
    step as ⟨a, ha⟩
    have : v.val.length < Usize.max := by rw [hv]; simp; omega
    step as ⟨v1, hv1⟩
    step as ⟨i1, hi1⟩
    step with sub_loop_spec bytes start len v1 i1 (by omega) hb (by
      rw [hv1, hv, hi1, ha, List.take_add_one]
      congr 1
      rw [List.getElem?_drop, List.getElem?_eq_getElem (by omega)]
      simp [hj]) as ⟨r, hr⟩
    exact hr
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = len.val := by scalar_tac
    rw [hv, this]
termination_by len.val - i.val
decreasing_by all_goals scalar_tac

theorem sub_spec (bytes : Slice U8) (start len : Usize) (hb : start.val + len.val ≤ bytes.val.length) :
    keyshare_core.container.sub bytes start len ⦃ r => r.val = (bytes.val.drop start.val).take len.val ⦄ := by
  unfold keyshare_core.container.sub
  step with sub_loop_spec bytes start len (alloc.vec.Vec.new U8) 0#usize (by simp) hb (by simp)
    as ⟨r, hr⟩
  exact hr

theorem cwipe_loop_spec (w : Slice U8) (i : Usize) :
    keyshare_core.container.wipe_loop w i ⦃ _ => True ⦄ := by
  unfold keyshare_core.container.wipe_loop
  if h : i < Slice.len w then
    simp only [h, ite_true]
    step as ⟨w1, hw1⟩
    step as ⟨i1, hi1⟩
    step with cwipe_loop_spec w1 i1
  else simp [h]
termination_by w.length - i.val
decreasing_by all_goals (subst_vars; simp_all; scalar_tac)

theorem cwipe_spec (v : Slice U8) : keyshare_core.container.wipe v ⦃ _ => True ⦄ := by
  unfold keyshare_core.container.wipe; exact cwipe_loop_spec v 0#usize

theorem cwipe_ok (v : Slice U8) : ∃ u, keyshare_core.container.wipe v = ok u := by
  obtain ⟨u, hu, -⟩ := spec_ok (cwipe_loop_spec v 0#usize)
  exact ⟨u, by unfold keyshare_core.container.wipe; exact hu⟩

/-! ### Constants -/

/-- `"KSC2"`. -/
def magicL : List U8 := [75#u8, 83#u8, 67#u8, 50#u8]

theorem magic_spec : keyshare_core.container.magic ⦃ m => m.val = magicL ⦄ := by
  unfold keyshare_core.container.magic
  step as ⟨m0, h0⟩
  have : m0.val.length < Usize.max := by rw [h0]; simp; scalar_tac
  step as ⟨m1, h1⟩
  have : m1.val.length < Usize.max := by rw [h1, h0]; simp; scalar_tac
  step as ⟨m2, h2⟩
  have : m2.val.length < Usize.max := by rw [h2, h1, h0]; simp; scalar_tac
  step as ⟨m3, h3⟩
  rw [h3, h2, h1, h0]; rfl

theorem enc_label_spec : keyshare_core.container.enc_label ⦃ v => v.val.length = 28 ⦄ := by
  unfold keyshare_core.container.enc_label
  step as ⟨sl, hsl⟩
  step with from_bytes_spec as ⟨v, hv⟩
  rw [hv, hsl, Array.val_to_slice, Array.make_val]; rfl

theorem mac_label_spec : keyshare_core.container.mac_label ⦃ v => v.val.length = 28 ⦄ := by
  unfold keyshare_core.container.mac_label
  step as ⟨sl, hsl⟩
  step with from_bytes_spec as ⟨v, hv⟩
  rw [hv, hsl, Array.val_to_slice, Array.make_val]; rfl

/-- The domain separator `"keyshare v2: container\0"`. -/
def domainL : List U8 :=
  [107#u8, 101#u8, 121#u8, 115#u8, 104#u8, 97#u8, 114#u8, 101#u8, 32#u8, 118#u8, 50#u8, 58#u8,
    32#u8, 99#u8, 111#u8, 110#u8, 116#u8, 97#u8, 105#u8, 110#u8, 101#u8, 114#u8, 0#u8]

theorem mac_domain_spec : keyshare_core.container.mac_domain ⦃ v => v.val = domainL ⦄ := by
  unfold keyshare_core.container.mac_domain
  step as ⟨sl, hsl⟩
  step with from_bytes_spec as ⟨v, hv⟩
  rw [hv, hsl, Array.val_to_slice, Array.make_val]; rfl

/-! ### Keys and keystream -/

/-- The primitives never fail and return blocks of the right lengths. -/
abbrev PrimOk : Prop := KeyshareSpec.PrimitivesOk inst p

theorem derive_keys_spec (hp : PrimOk inst p) (material : Slice U8) :
    keyshare_core.container.derive_keys inst p material ⦃ r =>
      r.1.val.length = 32 ∧ r.2.val.length = 64 ⦄ := by
  unfold keyshare_core.container.derive_keys
  step with enc_label_spec as ⟨l1, hl1⟩
  obtain ⟨full, hf, hfull⟩ := spec_ok (hp.hmac material (alloc.vec.Vec.deref l1))
  simp only [hf, Aeneas.Std.bind_ok]
  step with sub_spec (alloc.vec.Vec.deref full) 0#usize keyshare_core.container.AES_KEY_LEN
    (by simp [keyshare_core.container.AES_KEY_LEN, deref_val, hfull]) as ⟨a, ha⟩
  simp only [lift, alloc.vec.Vec.deref_mut]
  step with cwipe_spec
  step with mac_label_spec as ⟨l2, hl2⟩
  have H2 := hp.hmac material (alloc.vec.Vec.deref l2)
  step with H2 as ⟨mk, hmk⟩
  refine ⟨?_, hmk⟩
  rw [ha, deref_val]; simp [keyshare_core.container.AES_KEY_LEN, hfull]

theorem increment_loop_spec (counter : Slice U8) (carry : Bool) (i : Usize)
    (hi : i.val ≤ counter.length) :
    keyshare_core.container.increment_loop counter carry i ⦃ r => r.length = counter.length ⦄ := by
  unfold keyshare_core.container.increment_loop
  if h : i > 0#usize then
    simp only [h, ite_true]
    step as ⟨i1, hi1⟩
    split
    · step as ⟨a, ha⟩
      split
      · step as ⟨s1, hs1⟩
        step with increment_loop_spec s1 carry i1 (by simp [hs1]; scalar_tac) as ⟨r, hr⟩
        rw [hr, hs1]; simp
      · rename_i hne
        have : a.val < 255 := by
          have := a.hBounds
          have : a.val ≠ 255 := fun h' => hne (UScalar.eq_of_val_eq (by rw [h']; rfl))
          simp at *; omega
        step as ⟨a1, ha1⟩
        step as ⟨s1, hs1⟩
        step with increment_loop_spec s1 false i1 (by simp [hs1]; scalar_tac) as ⟨r, hr⟩
        rw [hr, hs1]; simp
    · step with increment_loop_spec counter carry i1 (by scalar_tac)
      assumption
  else
    simp [h]
termination_by i.val
decreasing_by all_goals scalar_tac

theorem increment_spec (counter : Slice U8) (h : counter.length = 16) :
    keyshare_core.container.increment counter ⦃ r => r.length = 16 ⦄ := by
  unfold keyshare_core.container.increment
  step with increment_loop_spec counter true keyshare_core.container.IV_LEN
    (by simp [keyshare_core.container.IV_LEN, h]) as ⟨r, hr⟩
  rw [hr, h]

theorem ks_inner_spec (n : Usize) (out block : alloc.vec.Vec U8) (i : Usize)
    (hb : block.val.length = 16) (hi : i.val ≤ 16) (ho : out.val.length ≤ n.val) :
    keyshare_core.container.keystream_loop0_loop0 n out block i ⦃ r =>
      r.val.length = min n.val (out.val.length + (16 - i.val)) ⦄ := by
  unfold keyshare_core.container.keystream_loop0_loop0
  have h16 : keyshare_core.container.IV_LEN.val = 16 := by simp [keyshare_core.container.IV_LEN]
  if h : i < keyshare_core.container.IV_LEN then
    simp only [h, ite_true]
    have hi16 : i.val < 16 := by rw [← h16]; scalar_tac
    if h2 : alloc.vec.Vec.len out < n then
      simp only [h2, ite_true]
      have hon : out.val.length < n.val := by scalar_tac
      step as ⟨a, ha⟩
      step as ⟨o1, ho1⟩
      step as ⟨i1, hi1⟩
      step with ks_inner_spec n o1 block i1 hb (by omega) (by rw [ho1]; simp; omega) as ⟨r, hr⟩
      rw [hr, ho1, hi1]; simp; omega
    else
      simp only [h2, ite_false, WP.spec_ok]
      have : n.val ≤ out.val.length := by scalar_tac
      omega
  else
    simp only [h, ite_false, WP.spec_ok]
    have : 16 ≤ i.val := by rw [← h16]; scalar_tac
    omega
termination_by 16 - i.val
decreasing_by all_goals scalar_tac

theorem ks_outer_spec (hp : PrimOk inst p) (key : Slice U8) (n : Usize) (out counter : alloc.vec.Vec U8)
    (hc : counter.val.length = 16) (ho : out.val.length ≤ n.val) :
    keyshare_core.container.keystream_loop0 inst p key n out counter ⦃ r => r.val.length = n.val ⦄ := by
  unfold keyshare_core.container.keystream_loop0
  if h : alloc.vec.Vec.len out < n then
    simp only [h, ite_true]
    have hon : out.val.length < n.val := by scalar_tac
    obtain ⟨blk, hblk, hbl⟩ := spec_ok (hp.aes key (alloc.vec.Vec.deref counter))
    simp only [hblk, Aeneas.Std.bind_ok]
    step with ks_inner_spec n out blk 0#usize hbl (by simp) ho as ⟨o1, ho1⟩
    simp only [lift, alloc.vec.Vec.deref_mut]
    step with cwipe_spec
    step with increment_spec counter.slice (by
      show counter.slice.val.length = 16; exact hc) as ⟨c1, hc1⟩
    step with ks_outer_spec hp key n o1 ⟨c1⟩ (by show c1.val.length = 16; exact hc1)
      (by rw [ho1]; omega)
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : n.val ≤ out.val.length := by scalar_tac
    omega
termination_by n.val - out.val.length
decreasing_by all_goals (rw [ho1]; simp; omega)

/-- **The keystream** has the requested length (for an IV of at least 16 bytes). -/
theorem keystream_spec (hp : PrimOk inst p) (key iv : Slice U8) (n : Usize) (hiv : 16 ≤ iv.val.length) :
    keyshare_core.container.keystream inst p key iv n ⦃ r => r.val.length = n.val ⦄ := by
  unfold keyshare_core.container.keystream
  step with sub_spec iv 0#usize keyshare_core.container.IV_LEN
    (by simp [keyshare_core.container.IV_LEN]; omega) as ⟨c, hc⟩
  step with ks_outer_spec inst p hp key n (alloc.vec.Vec.new U8) c
    (by rw [hc]; simp [keyshare_core.container.IV_LEN]; omega) (by simp) as ⟨r, hr⟩
  exact hr

/-! ### XOR and comparison -/

theorem xor_loop_spec (data ks : Slice U8) (out : alloc.vec.Vec U8) (i : Usize)
    (hk : data.val.length ≤ ks.val.length) (hi : i.val ≤ data.val.length)
    (ho : out.val = (List.range i.val).map (fun j => data.val.getD j 0#u8 ^^^ ks.val.getD j 0#u8)) :
    keyshare_core.container.xor_loop data ks out i ⦃ r =>
      r.val = (List.range data.val.length).map (fun j => data.val.getD j 0#u8 ^^^ ks.val.getD j 0#u8) ⦄ := by
  unfold keyshare_core.container.xor_loop
  if h : i < Slice.len data then
    simp only [h, ite_true]
    have hil : i.val < data.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨b, hb⟩
    step as ⟨c, hc⟩
    have : out.val.length < Usize.max := by rw [ho]; simp; scalar_tac
    step as ⟨o1, ho1⟩
    step as ⟨i1, hi1⟩
    step with xor_loop_spec data ks o1 i1 hk (by omega) (by
      rw [ho1, ho, hi1, List.range_succ, List.map_append]
      congr 1
      simp only [List.map_singleton, List.cons.injEq, and_true]
      have hc' : c = a ^^^ b := UScalar.eq_of_val_eq hc
      rw [hc', ha, hb, List.getD_eq_getElem _ _ hil, List.getD_eq_getElem _ _ (by omega)])
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : i.val = data.val.length := by simp [Slice.length] at *; scalar_tac
    rw [ho, this]
termination_by data.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

theorem xor_spec (data ks : Slice U8) (hk : data.val.length ≤ ks.val.length) :
    keyshare_core.container.xor data ks ⦃ r =>
      r.val = (List.range data.val.length).map (fun j => data.val.getD j 0#u8 ^^^ ks.val.getD j 0#u8) ⦄ := by
  unfold keyshare_core.container.xor
  step with xor_loop_spec data ks (alloc.vec.Vec.new U8) 0#usize hk (by simp) (by simp) as ⟨r, hr⟩
  exact hr

theorem equal_loop_spec (a b : Slice U8) (diff : U8) (i : Usize) (hl : a.val.length = b.val.length)
    (hi : i.val ≤ a.val.length) :
    keyshare_core.container.equal_loop a b diff i ⦃ d =>
      (d = 0#u8 ↔ diff = 0#u8 ∧ ∀ j, i.val ≤ j → j < a.val.length → a.val.getD j 0#u8 = b.val.getD j 0#u8) ⦄ := by
  unfold keyshare_core.container.equal_loop
  if h : i < Slice.len a then
    simp only [h, ite_true]
    have hil : i.val < a.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨x, hx⟩
    step as ⟨y, hy⟩
    step as ⟨z, hz⟩
    step as ⟨d1, hd1⟩
    step as ⟨i1, hi1⟩
    step with equal_loop_spec a b d1 i1 hl (by omega) as ⟨d, hd⟩
    have hz' : z = x ^^^ y := UScalar.eq_of_val_eq hz
    have hd1' : d1 = diff ||| z := UScalar.eq_of_val_eq hd1
    rw [hd, hd1', U8.or_eq_zero_iff, hz', U8.xor_eq_zero_iff, hx, hy]
    rw [← List.getD_eq_getElem (d := 0#u8), ← List.getD_eq_getElem (d := 0#u8)]
    constructor
    · rintro ⟨⟨h1, h2⟩, h3⟩
      refine ⟨h1, fun j hj1 hj2 => ?_⟩
      by_cases hj : j = i.val
      · subst hj; exact h2
      · exact h3 j (by omega) hj2
    · rintro ⟨h1, h3⟩
      exact ⟨⟨h1, h3 i.val le_rfl hil⟩, fun j hj1 hj2 => h3 j (by omega) hj2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : a.val.length ≤ i.val := by simp [Slice.length] at *; scalar_tac
    constructor
    · intro hd; exact ⟨hd, fun j h1 h2 => by omega⟩
    · intro hd; exact hd.1
termination_by a.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

theorem equal_spec (a b : Slice U8) :
    keyshare_core.container.equal a b ⦃ r => (r = true ↔ a.val = b.val) ⦄ := by
  unfold keyshare_core.container.equal
  if h : Slice.len a != Slice.len b then
    simp only [h, ite_true, WP.spec_ok]
    simp only [bne_iff_ne, ne_eq] at h
    simp only [Bool.false_eq_true, false_iff]
    intro heq; apply h; rw [Slice.ext _ _ heq]
  else
    simp only [h, Bool.false_eq_true, ite_false]
    have hl : a.val.length = b.val.length := by
      simp only [bne_iff_ne, ne_eq, Decidable.not_not] at h
      have := congrArg UScalar.val h; simpa using this
    step with equal_loop_spec a b 0#u8 0#usize hl (by simp) as ⟨d, hd⟩
    simp only [decide_eq_true_eq, hd, true_and]
    constructor
    · intro H
      apply List.ext_getElem hl
      intro j h1 h2
      have := H j (Nat.zero_le _) h1
      rwa [List.getD_eq_getElem _ _ h1, List.getD_eq_getElem _ _ h2] at this
    · intro H j _ _; rw [H]

theorem header_len : keyshare_core.container.HEADER_LEN ⦃ h => h.val = 25 ⦄ := by
  unfold keyshare_core.container.HEADER_LEN
  have h5 : keyshare_core.container.ID_LEN.val = 5 := by simp [keyshare_core.container.ID_LEN]
  have h16 : keyshare_core.container.IV_LEN.val = 16 := by simp [keyshare_core.container.IV_LEN]
  step with UScalar.add_spec (x := 4#usize) (y := keyshare_core.container.ID_LEN) (by rw [h5]; scalar_tac)
    as ⟨i, hi⟩
  step with UScalar.add_spec (x := i) (y := keyshare_core.container.IV_LEN) (by rw [h16, hi, h5]; scalar_tac)
    as ⟨h, hh⟩
  rw [hh, hi, h5, h16]

theorem looks_loop_spec (sealed : Slice U8) (m : alloc.vec.Vec U8) (okb : Bool) (i : Usize)
    (hm : m.val = magicL) (hs : 4 ≤ sealed.val.length) (hi : i.val ≤ 4) :
    keyshare_core.container.looks_like_container_loop sealed m okb i ⦃ r =>
      (r = true ↔ okb = true ∧ ∀ j, i.val ≤ j → j < 4 → sealed.val.getD j 0#u8 = magicL.getD j 0#u8) ⦄ := by
  unfold keyshare_core.container.looks_like_container_loop
  if h : i < 4#usize then
    simp only [h, ite_true]
    have hi4 : i.val < 4 := by scalar_tac
    have hml : i.val < m.length := by simp [hm, magicL]; omega
    step as ⟨x, hx⟩
    step as ⟨y, hy⟩
    have hxv : x = sealed.val.getD i.val 0#u8 := by rw [hx, List.getD_eq_getElem]
    have hyv : y = magicL.getD i.val 0#u8 := by
      have hml' : i.val < m.val.length := by simpa using hml
      rw [List.getD_eq_getElem?_getD, ← hm, List.getElem?_eq_getElem hml']; simp [hy]
    have hstep : (if x != y then ok false else ok okb : Result Bool) ⦃ ok2 =>
        (ok2 = true ↔ okb = true ∧ sealed.val.getD i.val 0#u8 = magicL.getD i.val 0#u8) ⦄ := by
      split
      · rename_i hne
        simp only [WP.spec_ok, Bool.false_eq_true, false_iff, not_and]
        intro _ heq; simp only [bne_iff_ne, ne_eq] at hne; exact hne (by rw [hxv, hyv, heq])
      · rename_i hne
        simp only [WP.spec_ok]
        simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hne
        constructor
        · intro hok; exact ⟨hok, by rw [← hxv, ← hyv, hne]⟩
        · intro h'; exact h'.1
    step with hstep as ⟨ok2, hok2⟩
    step as ⟨i3, hi3⟩
    step with looks_loop_spec sealed m ok2 i3 hm hs (by omega) as ⟨r, hr⟩
    rw [hr, hok2]
    constructor
    · rintro ⟨⟨h1, h2⟩, h3⟩
      refine ⟨h1, fun j hj1 hj2 => ?_⟩
      by_cases hj : j = i.val
      · subst hj; exact h2
      · exact h3 j (by omega) hj2
    · rintro ⟨h1, h3⟩
      exact ⟨⟨h1, h3 i.val le_rfl hi4⟩, fun j hj1 hj2 => h3 j (by omega) hj2⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : 4 ≤ i.val := by scalar_tac
    constructor
    · intro hd; exact ⟨hd, fun j h1 h2 => by omega⟩
    · intro hd; exact hd.1
termination_by 4 - i.val
decreasing_by all_goals scalar_tac

theorem looks_like_spec (sealed : Slice U8) :
    keyshare_core.container.looks_like_container sealed ⦃ r =>
      (r = true ↔ 89 ≤ sealed.val.length ∧ sealed.val.take 4 = magicL) ⦄ := by
  unfold keyshare_core.container.looks_like_container
  step with header_len as ⟨hl25, hh25⟩
  have h64 : keyshare_core.container.TAG_LEN.val = 64 := by simp [keyshare_core.container.TAG_LEN]
  step with UScalar.add_spec (x := hl25) (y := keyshare_core.container.TAG_LEN)
    (by rw [hh25, h64]; scalar_tac) as ⟨i2, hi2⟩
  have h89 : i2.val = 89 := by rw [hi2, hh25, h64]
  if h : Slice.len sealed < i2 then
    simp only [h, ite_true, WP.spec_ok, Bool.false_eq_true, false_iff, not_and]
    intro hl
    have : (Slice.len sealed).val < i2.val := h
    simp at this; omega
  else
    simp only [h, ite_false]
    have hl : 89 ≤ sealed.val.length := by scalar_tac
    step with magic_spec as ⟨m, hm⟩
    step with looks_loop_spec sealed m true 0#usize hm (by omega) (by simp) as ⟨r, hr⟩
    rw [hr]
    try simp only [true_and]
    constructor
    · intro H
      refine ⟨hl, ?_⟩
      apply List.ext_getElem (by simp [magicL]; omega)
      intro j h1 h2
      have hj : j < 4 := by simpa [magicL] using h2
      have := H j (Nat.zero_le _) hj
      rw [List.getD_eq_getElem _ _ (by omega), List.getD_eq_getElem _ _ h2] at this
      simpa using this
    · rintro ⟨_, H⟩ j _ hj
      rw [← H]
      simp [List.getD_eq_getElem?_getD, List.getElem?_take, hj]

/-! ### `seal` -/

/-- `d` XOR `ks`, over the length of `d`. -/
def xorL (d ks : List U8) : List U8 := (List.range d.length).map (fun j => d.getD j 0#u8 ^^^ ks.getD j 0#u8)

theorem u8_xor_cancel (a b : U8) : (a ^^^ b) ^^^ b = a := by
  apply toGF_inj
  rw [toGF_xor, toGF_xor]
  have h : toGF b + toGF b = 0 := by
    apply GF8.ext; show (toGF b).val ^^^ (toGF b).val = (GF8.ofParity 0).val; simp [GF8.ofParity]
  grind

theorem xorL_length (d ks : List U8) : (xorL d ks).length = d.length := by simp [xorL]

theorem xorL_cancel (d ks : List U8) : xorL (xorL d ks) ks = d := by
  apply List.ext_getElem
  · simp [xorL]
  intro j h1 h2
  simp only [xorL, List.getElem_map, List.getElem_range]
  rw [List.getD_eq_getElem _ _ (by simpa using h2)]
  simp only [List.getElem_map, List.getElem_range]
  rw [u8_xor_cancel, List.getD_eq_getElem _ _ h2]

theorem seal_spec (hp : PrimOk inst p) (pt material id iv : Slice U8) (hid : id.val.length = 5)
    (hiv : iv.val.length = 16) (hsz : pt.val.length + 200 ≤ Usize.max) :
    keyshare_core.container.seal inst p pt material id iv ⦃ c => ∃ A M KS T DS,
      keyshare_core.container.derive_keys inst p material = ok (A, M) ∧
      keyshare_core.container.keystream inst p (alloc.vec.Vec.deref A) iv (Slice.len pt) = ok KS ∧
      KS.val.length = pt.val.length ∧
      DS.val = domainL ++ (magicL ++ id.val ++ iv.val ++ xorL pt.val KS.val) ∧
      inst.hmac_sha512 p (alloc.vec.Vec.deref M) DS = ok T ∧ T.val.length = 64 ∧
      c.val = magicL ++ id.val ++ iv.val ++ xorL pt.val KS.val ++ T.val ⦄ := by
  unfold keyshare_core.container.seal
  obtain ⟨⟨A, M⟩, hdk, hA, hM⟩ := spec_ok (derive_keys_spec inst p hp material)
  have hdk' : keyshare_core.container.derive_keys inst p material ⦃ r => r = (A, M) ⦄ := by
    rw [hdk]; simp
  step with hdk' as ⟨A', M', hA', hM'⟩
  subst A' M'
  obtain ⟨KS, hks, hKS⟩ := spec_ok (keystream_spec inst p hp (alloc.vec.Vec.deref A) iv (Slice.len pt)
    (by omega))
  rw [hks, Aeneas.Std.bind_ok]
  step with xor_spec pt (alloc.vec.Vec.deref KS) (by rw [deref_val, hKS]; simp) as ⟨ct, hct⟩
  have hct' : ct.val = xorL pt.val KS.val := by rw [hct, deref_val]; rfl
  step with magic_spec as ⟨mg, hmg⟩
  step with concat_spec (alloc.vec.Vec.deref mg) id (by simp [deref_val, hmg, hid, magicL]; omega)
    as ⟨v1, hv1⟩
  step with concat_spec (alloc.vec.Vec.deref v1) iv (by
      simp [deref_val, hv1, hmg, hid, hiv, magicL]; omega) as ⟨hd, hhd⟩
  step with concat_spec (alloc.vec.Vec.deref hd) (alloc.vec.Vec.deref ct) (by
    simp [deref_val, hhd, hv1, hmg, hid, hiv, hct', magicL, xorL]; omega) as ⟨body, hbody⟩
  have hbv : body.val = magicL ++ id.val ++ iv.val ++ xorL pt.val KS.val := by
    rw [hbody, deref_val, hhd, deref_val, hv1, deref_val, hmg, deref_val, hct']
  step with mac_domain_spec as ⟨dm, hdm⟩
  step with concat_spec (alloc.vec.Vec.deref dm) (alloc.vec.Vec.deref body) (by
    simp [deref_val, hdm, hbv, hid, hiv, domainL, magicL, xorL]; omega) as ⟨v3, hv3⟩
  obtain ⟨T, hT, hTl⟩ := spec_ok (hp.hmac (alloc.vec.Vec.deref M) (alloc.vec.Vec.deref v3))
  rw [hT, Aeneas.Std.bind_ok]
  simp only [lift, alloc.vec.Vec.deref_mut]
  step with cwipe_spec
  step with cwipe_spec
  step with cwipe_spec
  step with concat_spec (alloc.vec.Vec.deref body) (alloc.vec.Vec.deref T) (by
    simp [deref_val, hbv, hTl, hid, hiv, magicL, xorL]; omega) as ⟨c, hc⟩
  refine ⟨A, M, KS, T, alloc.vec.Vec.deref v3, hdk, hks, by rw [hKS]; simp, ?_, hT, hTl, ?_⟩
  · rw [deref_val, hv3, deref_val, hdm, deref_val, hbv]
  · rw [hc, deref_val, hbv, deref_val]

/-! ### `open` undoes `seal` -/

theorem layout_facts (c id iv X T : List U8) (hid : id.length = 5) (hiv : iv.length = 16)
    (hT : T.length = 64) (hc : c = magicL ++ id ++ iv ++ X ++ T) :
    c.length = X.length + 89 ∧ c.take 4 = magicL ∧
    c.take (c.length - 64) = magicL ++ id ++ iv ++ X ∧
    (c.drop (c.length - 64)).take 64 = T ∧
    (c.drop 9).take 16 = iv ∧ (c.drop 25).take X.length = X := by
  have hm : magicL.length = 4 := rfl
  subst hc
  refine ⟨by simp [hm, hid, hiv, hT]; omega, ?_, ?_, ?_, ?_, ?_⟩
  · simp [List.take_append, hm]
  · have : (magicL ++ id ++ iv ++ X ++ T).length - 64 = (magicL ++ id ++ iv ++ X).length := by
      simp [hm, hid, hiv, hT]; omega
    rw [this, List.take_left' rfl]
  · have : (magicL ++ id ++ iv ++ X ++ T).length - 64 = (magicL ++ id ++ iv ++ X).length := by
      simp [hm, hid, hiv, hT]; omega
    rw [this, List.drop_left' rfl, List.take_of_length_le (by rw [hT])]
  · have e : magicL ++ id ++ iv ++ X ++ T = (magicL ++ id) ++ (iv ++ (X ++ T)) := by simp
    rw [e, List.drop_left' (by simp [hm, hid]), List.take_left' hiv]
  · have e : magicL ++ id ++ iv ++ X ++ T = (magicL ++ id ++ iv) ++ (X ++ T) := by simp
    rw [e, List.drop_left' (by simp [hm, hid, hiv]), List.take_left' rfl]

theorem open_seal (hp : PrimOk inst p) (pt material id iv : Slice U8) (hm : material.val.length = 32)
    (hid : id.val.length = 5) (hiv : iv.val.length = 16) (hsz : pt.val.length + 200 ≤ Usize.max)
    (c : alloc.vec.Vec U8) (hc : keyshare_core.container.seal inst p pt material id iv = ok c) :
    keyshare_core.container.open inst p (alloc.vec.Vec.deref c) material ⦃ r =>
      ∃ v, r = .Ok v ∧ v.val = pt.val ⦄ := by
  obtain ⟨c', hc', A, M, KS, T, DS, hdk, hks, hKSl, hDS, hT, hTl, hcv⟩ :=
    spec_ok (seal_spec inst p hp pt material id iv hid hiv hsz)
  rw [hc] at hc'
  simp only [Result.ok.injEq] at hc'
  subst hc'
  obtain ⟨hlen, htake4, hbody, htag, hivs, hct⟩ := layout_facts c.val id.val iv.val
    (xorL pt.val KS.val) T.val hid hiv hTl hcv
  rw [xorL_length] at hlen hct
  unfold keyshare_core.container.open
  step with looks_like_spec (alloc.vec.Vec.deref c) as ⟨b, hb⟩
  have hbt : b = true := hb.mpr ⟨by rw [deref_val]; omega, by rw [deref_val]; exact htake4⟩
  simp only [hbt, ite_true]
  have hml : ¬ (Slice.len material != keyshare_core.container.KEY_MATERIAL_LEN) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; simp [keyshare_core.container.KEY_MATERIAL_LEN, hm]
  simp only [hml, Bool.false_eq_true, ite_false]
  have h64 : keyshare_core.container.TAG_LEN.val = 64 := by simp [keyshare_core.container.TAG_LEN]
  step as ⟨bl, hbl⟩
  have hcl : (Slice.len (alloc.vec.Vec.deref c)).val = c.val.length := by simp [deref_val]
  rw [h64, hcl] at hbl
  step with sub_spec (alloc.vec.Vec.deref c) 0#usize bl (by simp [deref_val]; omega) as ⟨body, hbodyv⟩
  step with sub_spec (alloc.vec.Vec.deref c) bl keyshare_core.container.TAG_LEN
    (by rw [h64]; simp [deref_val]; omega) as ⟨tag, htagv⟩
  have hdk' : keyshare_core.container.derive_keys inst p material ⦃ r => r = (A, M) ⦄ := by
    rw [hdk]; simp
  step with hdk' as ⟨A', M', hA', hM'⟩
  subst A' M'
  step with mac_domain_spec as ⟨dm, hdm⟩
  have hbv : body.val = magicL ++ id.val ++ iv.val ++ xorL pt.val KS.val := by
    rw [hbodyv, deref_val, List.drop_zero, hbl]; simpa using hbody
  step with concat_spec (alloc.vec.Vec.deref dm) (alloc.vec.Vec.deref body) (by
    simp [deref_val, hdm, hbv, hid, hiv, domainL, magicL, xorL]; omega) as ⟨v1, hv1⟩
  have hDS' : alloc.vec.Vec.deref v1 = DS := Slice.ext _ _ (by
    rw [deref_val, hv1, deref_val, hdm, deref_val, hbv, hDS])
  rw [hDS', hT, Aeneas.Std.bind_ok]
  have htagT : tag.val = T.val := by rw [htagv, deref_val, hbl, h64]; exact htag
  step with equal_spec (alloc.vec.Vec.deref T) (alloc.vec.Vec.deref tag) as ⟨eq, heq⟩
  have heqt : eq = true := heq.mpr (by rw [deref_val, deref_val, htagT])
  simp only [heqt, ite_true]
  have h5 : keyshare_core.container.ID_LEN.val = 5 := by simp [keyshare_core.container.ID_LEN]
  have h16 : keyshare_core.container.IV_LEN.val = 16 := by simp [keyshare_core.container.IV_LEN]
  step as ⟨i2, hi2⟩
  rw [h5] at hi2
  step with sub_spec (alloc.vec.Vec.deref c) i2 keyshare_core.container.IV_LEN
    (by rw [hi2, h16]; simp [deref_val]; omega) as ⟨ivv, hivv⟩
  step with header_len as ⟨hl, hhl⟩
  step as ⟨ctl, hctl⟩
  rw [hhl, hbl] at hctl
  step with sub_spec (alloc.vec.Vec.deref c) hl ctl (by rw [hhl, hctl]; simp [deref_val]; omega)
    as ⟨ct, hctv⟩
  have hivS : alloc.vec.Vec.deref ivv = iv := Slice.ext _ _ (by
    rw [deref_val, hivv, deref_val, hi2, h16]; simpa using hivs)
  have hctlS : ctl = Slice.len pt := UScalar.eq_of_val_eq (by rw [hctl]; simp; omega)
  rw [hivS, hctlS, hks, Aeneas.Std.bind_ok]
  have hctv' : ct.val = xorL pt.val KS.val := by
    rw [hctv, deref_val, hhl, hctl, show c.val.length - 64 - 25 = pt.val.length by omega]
    exact hct
  step with xor_spec (alloc.vec.Vec.deref ct) (alloc.vec.Vec.deref KS) (by
    simp [deref_val, hctv', xorL, hKSl]) as ⟨pl, hpl⟩
  simp only [lift, alloc.vec.Vec.deref_mut]
  step with cwipe_spec
  step with cwipe_spec
  step with cwipe_spec
  refine ⟨pl, rfl, ?_⟩
  rw [hpl, deref_val, deref_val, hctv']
  exact xorL_cancel pt.val KS.val

/-! ### Anything `open` accepts is what `seal` produces -/

theorem body_split (l : List U8) (h : 89 ≤ l.length) :
    l.take (l.length - 64) =
      l.take 4 ++ (l.drop 4).take 5 ++ (l.drop 9).take 16 ++ (l.drop 25).take (l.length - 89) := by
  rw [show l.length - 64 = 4 + (5 + (16 + (l.length - 89))) by omega, List.take_add, List.take_add,
    List.take_add, List.drop_drop, List.drop_drop]
  simp [List.append_assoc]

theorem open_canonical (hp : PrimOk inst p) (sealed material : Slice U8) (v : alloc.vec.Vec U8)
    (hsz : sealed.val.length + 200 ≤ Usize.max)
    (H : keyshare_core.container.open inst p sealed material = ok (.Ok v))
    (ptS idS ivS : Slice U8) (hpt : ptS.val = v.val) (hid : idS.val = (sealed.val.drop 4).take 5)
    (hiv : ivS.val = (sealed.val.drop 9).take 16) :
    keyshare_core.container.seal inst p ptS material idS ivS ⦃ c => c.val = sealed.val ⦄ := by
  unfold keyshare_core.container.open at H
  obtain ⟨b, hbr, hb⟩ := spec_ok (looks_like_spec sealed)
  rw [hbr, Aeneas.Std.bind_ok] at H
  split at H
  swap; · simp at H
  rename_i hbt
  obtain ⟨hlen, htake4⟩ := hb.mp hbt
  simp only at H
  split at H
  · simp at H
  rename_i hml
  have hm : material.val.length = 32 := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hml
    have := congrArg UScalar.val hml; simpa [keyshare_core.container.KEY_MATERIAL_LEN] using this
  have h64 : keyshare_core.container.TAG_LEN.val = 64 := by simp [keyshare_core.container.TAG_LEN]
  have hcl : (Slice.len sealed).val = sealed.val.length := by simp
  obtain ⟨bl, hblr, hbl, -⟩ := spec_ok (UScalar.sub_spec (x := Slice.len sealed)
    (y := keyshare_core.container.TAG_LEN) (by rw [h64, hcl]; omega))
  have H1 := bind_ok_eq hblr H
  rw [h64, hcl] at hbl
  obtain ⟨body, hbodyr, hbodyv⟩ := spec_ok (sub_spec sealed 0#usize bl (by simp; omega))
  have H2 := bind_ok_eq hbodyr H1
  obtain ⟨tag, htagr, htagv⟩ := spec_ok (sub_spec sealed bl keyshare_core.container.TAG_LEN
    (by rw [h64]; omega))
  have H3 := bind_ok_eq htagr H2
  obtain ⟨⟨A, M⟩, hdk, hA, hM⟩ := spec_ok (derive_keys_spec inst p hp material)
  have H4 := bind_ok_eq hdk H3
  try dsimp only at H4
  obtain ⟨dm, hdmr, hdm⟩ := spec_ok mac_domain_spec
  have H5 := bind_ok_eq hdmr H4
  have hbv : body.val = sealed.val.take 4 ++ (sealed.val.drop 4).take 5 ++
      (sealed.val.drop 9).take 16 ++ (sealed.val.drop 25).take (sealed.val.length - 89) := by
    have e0 : (0#usize : Usize).val = 0 := by simp
    rw [hbodyv, e0, List.drop_zero, hbl]; exact body_split sealed.val hlen
  obtain ⟨v1, hv1r, hv1⟩ := spec_ok (concat_spec (alloc.vec.Vec.deref dm) (alloc.vec.Vec.deref body)
    (by simp [deref_val, hdm, hbodyv, domainL]; omega))
  have H6 := bind_ok_eq hv1r H5
  obtain ⟨W, hWr, hWl⟩ := spec_ok (hp.hmac (alloc.vec.Vec.deref M) (alloc.vec.Vec.deref v1))
  have H7 := bind_ok_eq hWr H6
  obtain ⟨eq, heqr, heq⟩ := spec_ok (equal_spec (alloc.vec.Vec.deref W) (alloc.vec.Vec.deref tag))
  have H8 := bind_ok_eq heqr H7
  split at H8
  swap; · simp only [lift, alloc.vec.Vec.deref_mut] at H8
          have H8a := bind_ok_eq rfl H8
          try dsimp only at H8a
          obtain ⟨u, hu⟩ := cwipe_ok A.slice
          have H8b := bind_ok_eq hu H8a
          have H8c := bind_ok_eq rfl H8b
          try dsimp only at H8c
          obtain ⟨u2, hu2⟩ := cwipe_ok M.slice
          have := bind_ok_eq hu2 H8c
          simp at this
  rename_i heqt
  have hWtag : W.val = tag.val := by simpa [deref_val] using heq.mp heqt
  have h5 : keyshare_core.container.ID_LEN.val = 5 := by simp [keyshare_core.container.ID_LEN]
  have h16 : keyshare_core.container.IV_LEN.val = 16 := by simp [keyshare_core.container.IV_LEN]
  obtain ⟨i2, hi2r, hi2⟩ := spec_ok (UScalar.add_spec (x := 4#usize) (y := keyshare_core.container.ID_LEN)
    (by rw [h5]; scalar_tac))
  have H9 := bind_ok_eq hi2r H8
  have hi2' : i2.val = 9 := by rw [hi2, h5]; simp
  obtain ⟨ivv, hivr, hivv⟩ := spec_ok (sub_spec sealed i2 keyshare_core.container.IV_LEN
    (by rw [hi2', h16]; omega))
  have H10 := bind_ok_eq hivr H9
  obtain ⟨hl, hlr, hhl⟩ := spec_ok header_len
  have H11 := bind_ok_eq hlr H10
  obtain ⟨ctl, hctlr, hctl, -⟩ := spec_ok (UScalar.sub_spec (x := bl) (y := hl) (by rw [hbl, hhl]; omega))
  have H12 := bind_ok_eq hctlr H11
  rw [hbl, hhl] at hctl
  obtain ⟨ct, hctr, hctv⟩ := spec_ok (sub_spec sealed hl ctl (by rw [hhl, hctl]; omega))
  have H13 := bind_ok_eq hctr H12
  obtain ⟨KS, hksr, hKSl⟩ := spec_ok (keystream_spec inst p hp (alloc.vec.Vec.deref A)
    (alloc.vec.Vec.deref ivv) ctl (by simp [deref_val, hivv, h16, hi2']; omega))
  have H14 := bind_ok_eq hksr H13
  obtain ⟨pl, hplr, hpl⟩ := spec_ok (xor_spec (alloc.vec.Vec.deref ct) (alloc.vec.Vec.deref KS)
    (by simp [deref_val, hctv, hKSl, hctl]))
  have H15 := bind_ok_eq hplr H14
  simp only [lift, alloc.vec.Vec.deref_mut] at H15
  have H16 := bind_ok_eq rfl H15
  try dsimp only at H16
  obtain ⟨u, hu⟩ := cwipe_ok KS.slice
  have H17 := bind_ok_eq hu H16
  have H18 := bind_ok_eq rfl H17
  try dsimp only at H18
  obtain ⟨u2, hu2⟩ := cwipe_ok A.slice
  have H19 := bind_ok_eq hu2 H18
  have H20 := bind_ok_eq rfl H19
  try dsimp only at H20
  obtain ⟨u3, hu3⟩ := cwipe_ok M.slice
  have H21 := bind_ok_eq hu3 H20
  simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at H21
  subst H21
  -- Now run `seal` on the same inputs.
  have hctv' : ct.val = (sealed.val.drop 25).take (sealed.val.length - 89) := by
    rw [hctv, hhl, hctl, show sealed.val.length - 64 - 25 = sealed.val.length - 89 by omega]
  have hptv : ptS.val = xorL ct.val KS.val := by
    rw [hpt, hpl, deref_val, deref_val]; rfl
  have hidl : idS.val.length = 5 := by rw [hid]; simp; omega
  have hivl : ivS.val.length = 16 := by rw [hiv]; simp; omega
  have hptl : ptS.val.length = sealed.val.length - 89 := by
    rw [hptv, xorL_length, hctv']; simp; omega
  obtain ⟨c, hcr, A', M', KS', T, DS, hdk', hks', hKSl', hDS, hT, hTl, hcv⟩ :=
    spec_ok (seal_spec inst p hp ptS material idS ivS hidl hivl (by omega))
  rw [hdk] at hdk'
  simp only [Result.ok.injEq, Prod.mk.injEq] at hdk'
  obtain ⟨rfl, rfl⟩ := hdk'
  have hivS : ivS = alloc.vec.Vec.deref ivv := Slice.ext _ _ (by
    rw [hiv, deref_val, hivv, hi2', h16])
  have hlS : Slice.len ptS = ctl := UScalar.eq_of_val_eq (by simp [hptl, hctl]; omega)
  rw [hivS, hlS, hksr] at hks'
  simp only [Result.ok.injEq] at hks'
  subst hks'
  have hxor : xorL ptS.val KS.val = ct.val := by rw [hptv, xorL_cancel]
  have hDS' : DS = alloc.vec.Vec.deref v1 := Slice.ext _ _ (by
    rw [hDS, deref_val, hv1, deref_val, hdm, deref_val, hbv, hxor, htake4, ← hid, ← hiv, hctv'])
  rw [hDS', hWr] at hT
  simp only [Result.ok.injEq] at hT
  subst hT
  rw [hcr]
  simp only [WP.spec_ok]
  rw [hcv, hxor, hWtag, htagv, h64, hbl, hid, hiv, hctv', ← htake4]
  rw [List.take_of_length_le (l := List.drop (sealed.val.length - 64) sealed.val) (by simp; omega)]
  rw [← body_split sealed.val hlen, List.take_append_drop]

end

end KeyshareCode
