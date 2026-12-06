/-
  GF(2^10) as a `Lean.Grind.Field`, built from the laws in GFCheck/Field10,
  and the map from the Rust code's `u16` symbols to it (the low 10 bits, as
  `gf10::mul` masks its inputs). With this, every theorem of V2 applies to
  the line code's symbols.
-/
import CodeProofs.GF10
import V2

open Lean.Grind Aeneas Aeneas.Std

namespace KeyshareCode

theorem ofU16_and (a : U16) : ofU16 (a &&& 1023#u16) = ofU16 a &&& 1023 := rfl

/-- `gf10::mul` never fails and is `mulSpec10`. -/
theorem gf10_mul_eq (a b : U16) :
    keyshare_core.gf10.mul a b = .ok (toU16 (mulSpec10 (ofU16 a) (ofU16 b))) := by
  unfold keyshare_core.gf10.mul
  simp only [lift, Aeneas.Std.bind_ok]
  have h := GF10Laws.all10_spec (GF10Laws.all10_spec gf10_mul_loop_check
    (GF10Laws.mask_lt (ofU16 a))) (GF10Laws.mask_lt (ofU16 b))
  have := reducesTo_ok16 h
  rw [← ofU16_and, ← ofU16_and, toU16_ofU16, toU16_ofU16] at this
  rw [this]; rfl

theorem invSpec10_mask (a : UInt16) : invSpec10 (a &&& 1023) = invSpec10 a := by
  have key : mulSpec10 (a &&& 1023) (a &&& 1023) = mulSpec10 a a := GF10Laws.mulSpec10_mask a a
  simp only [invSpec10, key]

theorem gf10_inv_mask (a : U16) :
    keyshare_core.gf10.inv a = keyshare_core.gf10.inv (a &&& 1023#u16) := by
  unfold keyshare_core.gf10.inv
  rw [gf10_mul_eq, gf10_mul_eq, ofU16_and, GF10Laws.mulSpec10_mask]

/-- `gf10::inv` never fails and is `invSpec10`. -/
theorem gf10_inv_eq (a : U16) :
    keyshare_core.gf10.inv a = .ok (toU16 (invSpec10 (ofU16 a))) := by
  rw [gf10_inv_mask]
  have h := GF10Laws.all10_spec gf10_inv_check (GF10Laws.mask_lt (ofU16 a))
  have := reducesTo_ok16 h
  rw [← ofU16_and, toU16_ofU16, ofU16_and, invSpec10_mask] at this
  exact this


/-- An element of GF(2^10): a `UInt16` below 1024. -/
@[ext] structure GF10 where
  val : UInt16
  lt : val < 1024
deriving DecidableEq

namespace GF10

open GF10Laws

/-- Characteristic 2: a natural number maps to its parity. -/
def ofParity (n : Nat) : GF10 := ⟨if n % 2 = 0 then 0 else 1, by split <;> decide⟩

instance : Add GF10 := ⟨fun a b => ⟨a.val ^^^ b.val, xor_lt a.lt b.lt⟩⟩
instance : Mul GF10 := ⟨fun a b => ⟨mulSpec10 a.val b.val, mul_lt _ _⟩⟩
instance : Neg GF10 := ⟨fun a => a⟩
instance : Sub GF10 := ⟨fun a b => a + b⟩
instance : Inv GF10 := ⟨fun a => ⟨invSpec10 a.val, inv_lt a.lt⟩⟩
instance : Div GF10 := ⟨fun a b => a * b⁻¹⟩
instance : NatCast GF10 := ⟨ofParity⟩
instance : IntCast GF10 := ⟨fun i => ofParity i.natAbs⟩
instance (n : Nat) : OfNat GF10 n := ⟨ofParity n⟩
instance : SMul Nat GF10 := ⟨fun n a => (n : GF10) * a⟩
instance : SMul Int GF10 := ⟨fun i a => (i : GF10) * a⟩

def npow (a : GF10) : Nat → GF10
  | 0 => 1
  | n + 1 => npow a n * a
instance : HPow GF10 Nat GF10 := ⟨npow⟩

def zpow (a : GF10) : Int → GF10
  | .ofNat n => npow a n
  | .negSucc n => (npow a (n + 1))⁻¹
instance : HPow GF10 Int GF10 := ⟨zpow⟩

@[simp] theorem add_val (a b : GF10) : (a + b).val = a.val ^^^ b.val := rfl
@[simp] theorem mul_val (a b : GF10) : (a * b).val = mulSpec10 a.val b.val := rfl
@[simp] theorem neg_val (a : GF10) : (-a).val = a.val := rfl
@[simp] theorem inv_val (a : GF10) : a⁻¹.val = invSpec10 a.val := rfl
@[simp] theorem zero_val : (0 : GF10).val = 0 := rfl
@[simp] theorem one_val : (1 : GF10).val = 1 := rfl

theorem ofParity_val (n : Nat) : (ofParity n).val = if n % 2 = 0 then 0 else 1 := rfl

theorem ofParity_succ (n : Nat) : ofParity (n + 1) = ofParity n + 1 := by
  ext1; simp only [ofParity_val, add_val, one_val]
  rcases Nat.mod_two_eq_zero_or_one n with h | h
  · have h1 : (n + 1) % 2 = 1 := by omega
    simp [h, h1]
  · have h1 : (n + 1) % 2 = 0 := by omega
    simp [h, h1]

instance commRing : Lean.Grind.CommRing GF10 where
  add_zero a := by ext1; simp
  add_comm a b := by ext1; simp [UInt16.xor_comm]
  add_assoc a b c := by ext1; simp [UInt16.xor_assoc]
  mul_assoc a b c := by ext1; simp [GF10Laws.mul_assoc a.lt b.lt c.lt]
  mul_one a := by ext1; simp [GF10Laws.mul_one a.lt]
  one_mul a := by
    ext1; simp only [mul_val, one_val]
    rw [GF10Laws.mul_comm (a := 1) (by decide) a.lt, GF10Laws.mul_one a.lt]
  mul_zero a := by ext1; simp [GF10Laws.mul_zero a.lt]
  right_distrib a b c := by
    ext1; simp only [mul_val, add_val]
    rw [GF10Laws.mul_comm (xor_lt a.lt b.lt) c.lt, mul_distrib c.lt a.lt b.lt,
      GF10Laws.mul_comm c.lt a.lt, GF10Laws.mul_comm c.lt b.lt]
  left_distrib a b c := by ext1; simp [mul_distrib a.lt b.lt c.lt]
  zero_mul a := by ext1; simp [GF10Laws.zero_mul a.lt]
  pow_zero a := rfl
  pow_succ a n := rfl
  ofNat_succ n := ofParity_succ n
  ofNat_eq_natCast n := rfl
  nsmul_eq_natCast_mul n a := rfl
  neg_add_cancel a := by ext1; simp
  sub_eq_add_neg a b := rfl
  neg_zsmul i a := by
    show ofParity (-i).natAbs * a = ofParity i.natAbs * a
    rw [Int.natAbs_neg]
  zsmul_natCast_eq_nsmul n a := rfl
  intCast_ofNat n := rfl
  intCast_neg i := by
    show ofParity (-i).natAbs = ofParity i.natAbs
    rw [Int.natAbs_neg]
  mul_comm a b := by ext1; simp [GF10Laws.mul_comm a.lt b.lt]

theorem npow_inv (a : GF10) (n : Nat) : (npow a n)⁻¹⁻¹ = npow a n := by
  ext1; simp [inv_inv (npow a n).lt]

instance field : Lean.Grind.Field GF10 where
  div_eq_mul_inv a b := rfl
  zero_ne_one := by intro h; have := congrArg GF10.val h; simp at this
  inv_zero := by ext1; simp [invSpec10_zero]
  mul_inv_cancel {a} h := by
    ext1; simp only [mul_val, inv_val, one_val]
    exact mul_inv a.lt (fun h' => h (GF10.ext h'))
  zpow_zero a := rfl
  zpow_succ a n := rfl
  zpow_neg a n := by
    match n with
    | .ofNat 0 => ext1; show (1 : UInt16) = invSpec10 1; rw [invSpec10_one]
    | .ofNat (k + 1) => rfl
    | .negSucc k => exact (npow_inv a (k + 1)).symm

end GF10

/-! ### The code's symbols as field elements -/

/-- A `u16` symbol of the Rust code as an element of GF(2^10): its low 10 bits. -/
def toGF10 (a : U16) : GF10 := ⟨ofU16 a &&& 1023, GF10Laws.mask_lt _⟩

theorem toGF10_val (a : U16) : (toGF10 a).val = ofU16 a &&& 1023 := rfl

theorem toGF10_xor (a b : U16) : toGF10 (a ^^^ b) = toGF10 a + toGF10 b := by
  ext1; simp only [toGF10_val, GF10.add_val]
  show (ofU16 a ^^^ ofU16 b) &&& 1023 = (ofU16 a &&& 1023) ^^^ (ofU16 b &&& 1023)
  apply UInt16.toBitVec_inj.mp; simp; ext i; simp
  cases (ofU16 a).toBitVec[i] <;> cases (ofU16 b).toBitVec[i] <;> simp

theorem toGF10_toU16 (x : UInt16) (h : x < 1024) : toGF10 (toU16 x) = ⟨x, h⟩ := by
  ext1; simp only [toGF10_val, ofU16_toU16]; exact GF10Laws.mask_of_lt h

theorem toGF10_mulSpec (a b : U16) :
    toGF10 (toU16 (mulSpec10 (ofU16 a) (ofU16 b))) = toGF10 a * toGF10 b := by
  rw [toGF10_toU16 _ (GF10Laws.mul_lt _ _)]
  ext1; simp only [GF10.mul_val, toGF10_val, GF10Laws.mulSpec10_mask]

theorem toGF10_invSpec (a : U16) :
    toGF10 (toU16 (invSpec10 (ofU16 a))) = (toGF10 a)⁻¹ := by
  have hl : invSpec10 (ofU16 a) < 1024 := by
    rw [← invSpec10_mask]; exact GF10Laws.inv_lt (GF10Laws.mask_lt _)
  rw [toGF10_toU16 _ hl]
  ext1; simp only [GF10.inv_val, toGF10_val, invSpec10_mask]

@[simp] theorem toGF10_zero : toGF10 0#u16 = 0 := by ext1; rfl
@[simp] theorem toGF10_one : toGF10 1#u16 = 1 := by ext1; rfl

end KeyshareCode
