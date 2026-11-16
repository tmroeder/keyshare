/-
  GF(2^8) as a `Lean.Grind.Field`, built from the exhaustively checked laws in
  GFCheck. With this, every theorem of V2 applies to bytes under keyshare's
  arithmetic.
-/
import GFCheck
import V2

open Lean.Grind

namespace KeyshareCode

/-- A byte under GF(2^8) arithmetic (XOR, `mulSpec`, `invSpec`). -/
@[ext] structure GF8 where
  val : UInt8
deriving DecidableEq

namespace GF8

/-- Characteristic 2: a natural number maps to its parity. -/
def ofParity (n : Nat) : GF8 := ⟨if n % 2 = 0 then 0 else 1⟩

instance : Add GF8 := ⟨fun a b => ⟨a.val ^^^ b.val⟩⟩
instance : Mul GF8 := ⟨fun a b => ⟨mulSpec a.val b.val⟩⟩
instance : Neg GF8 := ⟨fun a => a⟩
instance : Sub GF8 := ⟨fun a b => a + b⟩
instance : Inv GF8 := ⟨fun a => ⟨invSpec a.val⟩⟩
instance : Div GF8 := ⟨fun a b => a * b⁻¹⟩
instance : NatCast GF8 := ⟨ofParity⟩
instance : IntCast GF8 := ⟨fun i => ofParity i.natAbs⟩
instance (n : Nat) : OfNat GF8 n := ⟨ofParity n⟩
instance : SMul Nat GF8 := ⟨fun n a => (n : GF8) * a⟩
instance : SMul Int GF8 := ⟨fun i a => (i : GF8) * a⟩

def npow (a : GF8) : Nat → GF8
  | 0 => 1
  | n + 1 => npow a n * a
instance : HPow GF8 Nat GF8 := ⟨npow⟩

def zpow (a : GF8) : Int → GF8
  | .ofNat n => npow a n
  | .negSucc n => (npow a (n + 1))⁻¹
instance : HPow GF8 Int GF8 := ⟨zpow⟩

@[simp] theorem add_val (a b : GF8) : (a + b).val = a.val ^^^ b.val := rfl
@[simp] theorem mul_val (a b : GF8) : (a * b).val = mulSpec a.val b.val := rfl
@[simp] theorem neg_val (a : GF8) : (-a).val = a.val := rfl
@[simp] theorem inv_val (a : GF8) : a⁻¹.val = invSpec a.val := rfl
@[simp] theorem zero_val : (0 : GF8).val = 0 := rfl
@[simp] theorem one_val : (1 : GF8).val = 1 := rfl

theorem ofParity_val (n : Nat) : (ofParity n).val = if n % 2 = 0 then 0 else 1 := rfl

theorem ofParity_succ (n : Nat) : ofParity (n + 1) = ofParity n + 1 := by
  ext1; simp only [ofParity_val, add_val, one_val]
  rcases Nat.mod_two_eq_zero_or_one n with h | h
  · have h1 : (n + 1) % 2 = 1 := by omega
    simp [h, h1]
  · have h1 : (n + 1) % 2 = 0 := by omega
    simp [h, h1]

instance commRing : CommRing GF8 where
  add_zero a := by ext1; simp
  add_comm a b := by ext1; simp [UInt8.xor_comm]
  add_assoc a b c := by ext1; simp [UInt8.xor_assoc]
  mul_assoc a b c := by ext1; simp [mulSpec_assoc]
  mul_one a := by ext1; simp [mulSpec_one]
  one_mul a := by ext1; simp [mulSpec_comm 1, mulSpec_one]
  mul_zero a := by ext1; simp [mulSpec_zero]
  right_distrib a b c := by ext1; simp [mulSpec_comm _ c.val, mulSpec_distrib]
  left_distrib a b c := by ext1; simp [mulSpec_distrib]
  zero_mul a := by ext1; simp [mulSpec_comm 0, mulSpec_zero]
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
  mul_comm a b := by ext1; simp [mulSpec_comm]

theorem npow_inv (a : GF8) (n : Nat) : (npow a n)⁻¹⁻¹ = npow a n := by
  ext1; simp [invSpec_invSpec]

instance field : Field GF8 where
  div_eq_mul_inv a b := rfl
  zero_ne_one := by decide
  inv_zero := by ext1; simp [invSpec_zero]
  mul_inv_cancel {a} h := by
    ext1; simp only [mul_val, inv_val, one_val]
    exact mulSpec_inv a.val (fun h' => h (GF8.ext h'))
  zpow_zero a := rfl
  zpow_succ a n := rfl
  zpow_neg a n := by
    match n with
    | .ofNat 0 => ext1; show (1 : UInt8) = invSpec 1; rw [invSpec_one]
    | .ofNat (k + 1) => rfl
    | .negSucc k => exact (npow_inv a (k + 1)).symm

end GF8
end KeyshareCode

namespace KeyshareCode.GF8
/-! The V2 theorems, specialised to keyshare's bytes. -/

theorem lagrange_correct (pts : List (GF8 × GF8)) (f : List GF8)
    (hnd : (pts.map Prod.fst).Nodup) (hlen : f.length ≤ pts.length)
    (hpts : ∀ p ∈ pts, Keyshare.horner f p.1 = p.2) :
    ∀ z, KeyshareV2.lagrange pts z = Keyshare.horner f z :=
  KeyshareV2.lagrange_correct pts f hnd hlen hpts

theorem shamir_key_perfect (m : Nat) (xs : List GF8) (hx : ∀ x ∈ xs, x ≠ 0)
    (hm : xs.length ≤ m) :
    Keyshare.PerfectlySecret (fun (s : Fin 32 → GF8) (c : Fin 32 → Keyshare.Coeffs GF8 m) =>
      fun i => Keyshare.view xs (s i) (c i).1) :=
  KeyshareV2.shamir_key_perfect m xs hx hm

end KeyshareCode.GF8
