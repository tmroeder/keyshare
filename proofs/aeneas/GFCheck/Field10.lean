import GFSpec
/-! The field laws of `mulSpec10`/`invSpec10` (with XOR as addition) on values
below 1024. Each `native_decide` runs one of the checks of `GFSpec/Mul10.lean`
(at most 1024^2 · 10 cases); the laws follow from them. -/

theorem checkComm10_ok : checkComm10 = true := by native_decide
theorem checkRange10_ok : checkRange10 = true := by native_decide
theorem checkUnary10_ok : checkUnary10 = true := by native_decide
theorem checkLog10_ok : checkLog10 = true := by native_decide
theorem checkExp10_ok : checkExp10 = true := by native_decide
theorem checkLin10_ok : checkLin10 = true := by native_decide
theorem checkBits10_ok : checkBits10 = true := by native_decide
theorem invSpec10_zero : invSpec10 0 = 0 := by native_decide
theorem invSpec10_one : invSpec10 1 = 1 := by native_decide

/-! ### The laws, derived from the checks -/

namespace GF10Laws

theorem all10_spec {p : UInt16 → Bool} (h : all10 p = true) {a : UInt16} (ha : a < 1024) :
    p a = true := by
  unfold all10 at h
  rw [List.all_eq_true] at h
  have h1 := h a.toNat (List.mem_range.mpr (by rw [UInt16.lt_iff_toNat_lt] at ha; simpa using ha))
  simpa using h1

theorem mask_lt (a : UInt16) : (a &&& 1023) < 1024 := by
  rw [UInt16.lt_iff_toNat_lt]; simp
  exact Nat.lt_of_le_of_lt Nat.and_le_right (by decide)

theorem mask_mask (a : UInt16) : (a &&& 1023) &&& 1023 = a &&& 1023 := by grind

theorem mask_of_lt {a : UInt16} (h : a < 1024) : a &&& 1023 = a := by
  apply UInt16.toNat_inj.mp
  rw [UInt16.lt_iff_toNat_lt] at h
  simp
  have : a.toNat &&& 1023 = a.toNat % 2 ^ 10 := Nat.and_two_pow_sub_one_eq_mod _ 10
  rw [this]; simp at h; omega

theorem xor_lt {a b : UInt16} (ha : a < 1024) (hb : b < 1024) : a ^^^ b < 1024 := by
  rw [UInt16.lt_iff_toNat_lt] at *; simp at *; exact Nat.xor_lt_two_pow (n := 10) ha hb

theorem mulSpec10_mask (a b : UInt16) : mulSpec10 (a &&& 1023) (b &&& 1023) = mulSpec10 a b := by
  simp only [mulSpec10, mask_mask]

theorem mul_lt (a b : UInt16) : mulSpec10 a b < 1024 := by
  rw [← mulSpec10_mask]
  have := all10_spec (all10_spec checkRange10_ok (mask_lt a)) (mask_lt b)
  simpa using this

theorem mul_comm {a b : UInt16} (ha : a < 1024) (hb : b < 1024) :
    mulSpec10 a b = mulSpec10 b a := by
  have := all10_spec (all10_spec checkComm10_ok ha) hb
  simpa using this

theorem unary {a : UInt16} (ha : a < 1024) :
    mulSpec10 a 1 = a ∧ mulSpec10 a 0 = 0 ∧ invSpec10 a < 1024 ∧
      invSpec10 (invSpec10 a) = a ∧ (a ≠ 0 → mulSpec10 a (invSpec10 a) = 1) := by
  have := all10_spec checkUnary10_ok ha
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, Bool.or_eq_true] at this
  obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩ := this
  refine ⟨h1, h2, h3, h4, fun hne => ?_⟩
  rcases h5 with h | h
  · exact absurd h hne
  · exact h

theorem mul_one {a : UInt16} (ha : a < 1024) : mulSpec10 a 1 = a := (unary ha).1
theorem mul_zero {a : UInt16} (ha : a < 1024) : mulSpec10 a 0 = 0 := (unary ha).2.1
theorem inv_lt {a : UInt16} (ha : a < 1024) : invSpec10 a < 1024 := (unary ha).2.2.1
theorem inv_inv {a : UInt16} (ha : a < 1024) : invSpec10 (invSpec10 a) = a := (unary ha).2.2.2.1
theorem mul_inv {a : UInt16} (ha : a < 1024) (h : a ≠ 0) : mulSpec10 a (invSpec10 a) = 1 :=
  (unary ha).2.2.2.2 h
theorem zero_mul {b : UInt16} (hb : b < 1024) : mulSpec10 0 b = 0 := by
  rw [mul_comm (by decide) hb, mul_zero hb]

theorem exp_facts {i : Nat} (hi : i < 1023) :
    logF (expF i) = i ∧ expF i ≠ 0 ∧ expF i < 1024 := by
  have h := checkExp10_ok
  unfold checkExp10 at h
  rw [List.all_eq_true] at h
  have := h i (List.mem_range.mpr hi)
  simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne, ne_eq, decide_eq_true_eq] at this
  exact ⟨this.1.1, this.1.2, this.2⟩

theorem mul_log {a b : UInt16} (ha : a < 1024) (hb : b < 1024) (ha0 : a ≠ 0) (hb0 : b ≠ 0) :
    mulSpec10 a b = expF ((logF a + logF b) % 1023) := by
  have := all10_spec (all10_spec checkLog10_ok ha) hb
  simp only [Bool.or_eq_true, beq_iff_eq] at this
  rcases this with (h | h) | h
  · exact absurd h ha0
  · exact absurd h hb0
  · exact h

theorem mul_ne_zero {a b : UInt16} (ha : a < 1024) (hb : b < 1024) (ha0 : a ≠ 0) (hb0 : b ≠ 0) :
    mulSpec10 a b ≠ 0 := by
  rw [mul_log ha hb ha0 hb0]; exact (exp_facts (Nat.mod_lt _ (by decide))).2.1

theorem log_mul {a b : UInt16} (ha : a < 1024) (hb : b < 1024) (ha0 : a ≠ 0) (hb0 : b ≠ 0) :
    logF (mulSpec10 a b) = (logF a + logF b) % 1023 := by
  rw [mul_log ha hb ha0 hb0]; exact (exp_facts (Nat.mod_lt _ (by decide))).1

theorem mul_assoc {a b c : UInt16} (ha : a < 1024) (hb : b < 1024) (hc : c < 1024) :
    mulSpec10 (mulSpec10 a b) c = mulSpec10 a (mulSpec10 b c) := by
  by_cases ha0 : a = 0
  · subst ha0; rw [zero_mul hb, zero_mul hc, zero_mul (mul_lt _ _)]
  by_cases hb0 : b = 0
  · subst hb0; rw [mul_zero ha, zero_mul hc, mul_zero ha]
  by_cases hc0 : c = 0
  · subst hc0; rw [mul_zero (mul_lt _ _), mul_zero hb, mul_zero ha]
  rw [mul_log (mul_lt _ _) hc (mul_ne_zero ha hb ha0 hb0) hc0,
    mul_log ha (mul_lt _ _) ha0 (mul_ne_zero hb hc hb0 hc0), log_mul ha hb ha0 hb0,
    log_mul hb hc hb0 hc0]
  apply congrArg expF; omega

theorem bits {b c : UInt16} (hb : b < 1024) (hc : c < 1024) {i : Nat} (hi : i < 10) :
    bit (b ^^^ c) i = (bit b i ^^^ bit c i) ∧ (bit b i = 0 ∨ bit b i = 1) := by
  have h := all10_spec (all10_spec checkBits10_ok hb) hc
  rw [List.all_eq_true] at h
  have := h i (List.mem_range.mpr hi)
  simp only [Bool.and_eq_true, beq_iff_eq, Bool.or_eq_true] at this
  exact this

theorem xor_cases (A B T x y : UInt16) (hx : x = 0 ∨ x = 1) (hy : y = 0 ∨ y = 1) :
    (A ^^^ B) ^^^ (if (x ^^^ y) == 1 then T else 0) =
      (A ^^^ (if x == 1 then T else 0)) ^^^ (B ^^^ (if y == 1 then T else 0)) := by
  rcases hx with rfl | rfl <;> rcases hy with rfl | rfl <;> simp <;>
  first
  | (apply UInt16.toBitVec_inj.mp; simp; ext i; simp
     cases A.toBitVec[i] <;> cases B.toBitVec[i] <;> cases T.toBitVec[i] <;> rfl)
  | exact UInt16.xor_assoc A B T
  | skip

theorem lin_xor (a : UInt16) {b c : UInt16} (hb : b < 1024) (hc : c < 1024) :
    ∀ n, n ≤ 10 → linAux a (b ^^^ c) n = linAux a b n ^^^ linAux a c n
  | 0, _ => by simp [linAux]
  | n + 1, hn => by
    have ih := lin_xor a hb hc n (by omega)
    obtain ⟨hbit, hb01⟩ := bits hb hc (i := n) (by omega)
    have hc01 := (bits hc hb (i := n) (by omega)).2
    simp only [linAux]
    rw [ih]
    show _ ^^^ (if bit (b ^^^ c) n == 1 then _ else _) =
      (_ ^^^ (if bit b n == 1 then _ else _)) ^^^ (_ ^^^ (if bit c n == 1 then _ else _))
    rw [hbit]
    exact xor_cases _ _ _ _ _ hb01 hc01

theorem mul_lin {a b : UInt16} (ha : a < 1024) (hb : b < 1024) : mulSpec10 a b = linAux a b 10 := by
  have := all10_spec (all10_spec checkLin10_ok ha) hb
  simpa using this

theorem mul_distrib {a b c : UInt16} (ha : a < 1024) (hb : b < 1024) (hc : c < 1024) :
    mulSpec10 a (b ^^^ c) = mulSpec10 a b ^^^ mulSpec10 a c := by
  rw [mul_lin ha (xor_lt hb hc), mul_lin ha hb, mul_lin ha hc, lin_xor a hb hc 10 (Nat.le_refl _)]

end GF10Laws
