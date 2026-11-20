/-
  Proofs of the statements in `KeyshareSpec.lean`, from the code-level
  theorems about `split_*` (Split.lean) and `combine` (Combine.lean).
-/
import CodeProofs.Container
import CodeProofs.RNG
import KeyshareSpec.Defs

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2 KeyshareSpec

namespace KeyshareCode

/-! ### The input to `combine` -/

theorem encodes_B (bytes : Slice U8) (lens : Slice Usize) (ins : List (List U8)) (len : Nat)
    (he : Encodes bytes lens ins) (hu : ∀ s ∈ ins, s.length = len) (q k : Nat)
    (hq : q < ins.length) (hk : k < len) :
    B bytes len q k = (ins.getD q []).getD k 0#u8 := by
  unfold B; rw [he.1]; exact flatten_getD len 0#u8 ins hu q k hq hk

theorem encodes_size (bytes : Slice U8) (lens : Slice Usize) (ins : List (List U8)) (len : Nat)
    (he : Encodes bytes lens ins) (hu : ∀ s ∈ ins, s.length = len) :
    bytes.length = ins.length * len := by
  simp only [Slice.length]; rw [he.1, flatten_length len ins hu]

theorem encodes_lens (bytes : Slice U8) (lens : Slice Usize) (ins : List (List U8)) (len : Nat)
    (he : Encodes bytes lens ins) (hu : ∀ s ∈ ins, s.length = len) (hpos : 1 ≤ ins.length) :
    LensInput lens ins.length len := by
  have hl : lens.val.length = ins.length := by simpa using congrArg List.length he.2
  refine ⟨by simpa [Slice.length] using hl, hpos, fun q hq => ?_⟩
  have hq' : q < lens.val.length := by omega
  have h3 := congrArg (fun l => l[q]?) he.2
  simp only [List.getElem?_map, List.getElem?_eq_getElem hq', List.getElem?_eq_getElem hq,
    Option.map_some, Option.some.injEq] at h3
  rw [List.getD_eq_getElem _ _ hq', h3]
  exact hu _ (List.getElem_mem _)

/-! ### Shamir shares -/

/-- What `split_shamir` returns, under valid parameters. -/
theorem split_shamir_ok (secret coeffs : Slice U8) (t n : Usize)
    (hv : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧ coeffs.length = secret.length * (t.val - 1))
    (hsize : secret.length + 2 ≤ Usize.max) :
    keyshare_core.sharing.split_shamir secret coeffs t n ⦃ r =>
      ∃ shares, r = .Ok shares ∧ (shareList shares).length = n.val ∧
        ∃ m : Usize, m.val = t.val - 1 ∧
          ∀ q < n.val, ShamirShareOk secret coeffs m q ((shareList shares).getD q []) ⦄ := by
  have hover : secret.length * (t.val - 1) ≤ Usize.max := by
    rw [← hv.2.2.2]; simp [Slice.length]
  have := split_shamir_spec secret coeffs t n hsize hover
  apply WP.spec_mono this
  intro r hr
  cases r with
  | Ok shares =>
    obtain ⟨_, _, _, _, hl, m, hm, hq⟩ := hr
    exact ⟨shares, rfl, by simpa [shareList] using hl, m, hm, fun q hq' => by
      simpa [shareList, vals] using hq q hq'⟩
  | Err e => exact absurd hv hr

/-- The data of a Shamir share at the point `x`. -/
theorem share_at_data (secret coeffs : Slice U8) (m : Usize) (x : U8)
    (hc : coeffs.length = secret.length * m.val) :
    (outVal (keyshare_core.shamir.share_at secret coeffs m x)).length = secret.length ∧
      ∀ i < secret.length, toGF ((outVal (keyshare_core.shamir.share_at secret coeffs m x)).getD i 0#u8) =
        horner ((gfList secret.val).getD i 0 :: coeffRow (gfList coeffs.val) m.val i) (toGF x) := by
  obtain ⟨d, hd, h1, h2⟩ := spec_ok (share_at_spec secret coeffs m x hc)
  rw [hd, outVal_ok]
  exact ⟨by simpa using h1, fun i hi => by rw [h2 i hi]; rfl⟩

theorem horner_cons_zero (a : GF8) (c : List GF8) : horner (a :: c) 0 = a := by
  simp [horner]; grind

/-- A list of `k` Shamir shares from `split_shamir`, each possibly altered,
read as the input of `combine`: points, lengths, kinds. -/
theorem shamir_input (secret coeffs : Slice U8) (m : Usize) (hc : coeffs.length = secret.length * m.val)
    (sent : List (List U8)) (J : List Nat) (hJ : J.Nodup) (hJlt : ∀ j ∈ J, j < 255)
    (hsent : ∀ q < J.length, ShamirShareOk secret coeffs m (J.getD q 0) (sent.getD q []))
    (hsl : sent.length = J.length)
    (recv : List (List U8)) (hrl : recv.length = J.length)
    (hhdr : ∀ q < J.length, (recv.getD q []).length = (sent.getD q []).length ∧
      (recv.getD q []).take 2 = (sent.getD q []).take 2)
    (bytes : Slice U8) (lens : Slice Usize) (he : Encodes bytes lens recv) :
    ShamirInput bytes J.length (secret.length + 2) ∧ (∀ s ∈ recv, s.length = secret.length + 2) ∧
      ∀ q < J.length, ∃ x : U8, x.val = J.getD q 0 + 1 ∧ X bytes (secret.length + 2) q = x ∧
        sent.getD q [] = [1#u8, x] ++ outVal (keyshare_core.shamir.share_at secret coeffs m x) := by
  have hrs : ∀ q < J.length, ∃ x : U8, x.val = J.getD q 0 + 1 ∧
      (recv.getD q []).length = secret.length + 2 ∧
      (recv.getD q []).getD 0 0#u8 = 1#u8 ∧ (recv.getD q []).getD 1 0#u8 = x ∧
      sent.getD q [] = [1#u8, x] ++ outVal (keyshare_core.shamir.share_at secret coeffs m x) := by
    intro q hq
    obtain ⟨x, hx, hs⟩ := hsent q hq
    obtain ⟨hl, ht⟩ := hhdr q hq
    have hdl := (share_at_data secret coeffs m x hc).1
    refine ⟨x, hx, by rw [hl, hs]; simp [hdl], ?_, ?_, hs⟩
    · have : (recv.getD q []).getD 0 0#u8 = ((recv.getD q []).take 2).getD 0 0#u8 := by
        simp [List.getD_eq_getElem?_getD, List.getElem?_take]
      rw [this, ht, hs]; rfl
    · have : (recv.getD q []).getD 1 0#u8 = ((recv.getD q []).take 2).getD 1 0#u8 := by
        simp [List.getD_eq_getElem?_getD, List.getElem?_take]
      rw [this, ht, hs]; rfl
  have hu : ∀ s ∈ recv, s.length = secret.length + 2 := by
    intro s hs
    obtain ⟨q, hq, rfl⟩ := List.mem_iff_getElem.mp hs
    obtain ⟨x, -, hl, -⟩ := hrs q (by omega)
    rw [← List.getD_eq_getElem (d := [])]; exact hl
  have hB : ∀ q < J.length, ∀ k < secret.length + 2,
      B bytes (secret.length + 2) q k = (recv.getD q []).getD k 0#u8 := fun q hq k hk =>
    encodes_B bytes lens recv _ he hu q k (by omega) hk
  have hX : ∀ q < J.length, ∃ x : U8, x.val = J.getD q 0 + 1 ∧ X bytes (secret.length + 2) q = x ∧
      sent.getD q [] = [1#u8, x] ++ outVal (keyshare_core.shamir.share_at secret coeffs m x) := by
    intro q hq
    obtain ⟨x, hx, -, -, h1, hs⟩ := hrs q hq
    exact ⟨x, hx, by rw [X, hB q hq 1 (by omega), h1], hs⟩
  refine ⟨⟨by omega, by rw [encodes_size bytes lens recv _ he hu, hrl], fun q hq => ?_, fun q hq => ?_,
    fun q hq q' hq' hne => ?_⟩, hu, hX⟩
  · obtain ⟨x, -, -, h0, -⟩ := hrs q hq
    rw [hB q hq 0 (by omega), h0]
  · obtain ⟨x, hx, hXq, -⟩ := hX q hq
    rw [hXq]; intro h; rw [h] at hx; simp at hx
  · obtain ⟨x, hx, hXq, -⟩ := hX q hq
    obtain ⟨x', hx', hXq', -⟩ := hX q' hq'
    rw [hXq, hXq']
    intro h; subst h
    have : J.getD q 0 = J.getD q' 0 := by omega
    rw [List.getD_eq_getElem _ _ hq, List.getD_eq_getElem _ _ hq'] at this
    exact hne ((List.Nodup.getElem_inj_iff hJ).mp this)

theorem pick_getD (L : List (List U8)) (J : List Nat) (q : Nat) (hq : q < J.length) :
    (pick L J).getD q [] = L.getD (J.getD q 0) [] := by
  simp [pick, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_eq_getElem hq]

theorem pick_length (L : List (List U8)) (J : List Nat) : (pick L J).length = J.length := by
  simp [pick]

theorem getD_mem_lt (J : List Nat) (q : Nat) (hq : q < J.length) : J.getD q 0 ∈ J := by
  rw [List.getD_eq_getElem _ _ hq]; exact List.getElem_mem _

theorem secret_eq_of_toGF (a b : List U8) (hl : a.length = b.length)
    (h : ∀ i < b.length, toGF (a.getD i 0#u8) = toGF (b.getD i 0#u8)) : a = b := by
  apply List.ext_getElem hl
  intro i h1 h2
  have := toGF_inj (h i h2)
  rwa [List.getD_eq_getElem _ _ h1, List.getD_eq_getElem _ _ h2] at this

/-- The polynomial of byte `i` of a Shamir split: the secret byte, then the
coefficients. -/
def bytePoly (secret coeffs : Slice U8) (m : Nat) (i : Nat) : List GF8 :=
  (gfList secret.val).getD i 0 :: coeffRow (gfList coeffs.val) m i

theorem bytePoly_length (secret coeffs : Slice U8) (m : Nat) (i : Nat)
    (hc : coeffs.length = secret.length * m) (hi : i < secret.length) :
    (bytePoly secret coeffs m i).length = m + 1 := by
  simp only [bytePoly, List.length_cons]
  rw [coeffRow_length]
  have : (i + 1) * m ≤ secret.length * m := Nat.mul_le_mul_right _ (by omega)
  simp [gfList_length]; simp [Slice.length] at hc; rw [hc]; simpa [Slice.length] using this

/-- **Round trip.** -/
theorem shamir_round_trip_proof (secret coeffs : Slice U8) (t n : Usize)
    (hv : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧ coeffs.length = secret.length * (t.val - 1))
    (hsize : secret.length + 2 ≤ Usize.max) :
    keyshare_core.sharing.split_shamir secret coeffs t n ⦃ r => ∃ shares, r = .Ok shares ∧
      ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → t.val ≤ J.length →
      ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens (pick (shareList shares) J) →
      ∀ thr : Option Usize, (thr = some t ∨ thr = none) →
        keyshare_core.sharing.combine bytes lens thr ⦃ res => ∃ c, res = .Ok c ∧
          c.secret.val = secret.val ∧ c.bad_shares.val = [] ⦄ ⦄ := by
  apply WP.spec_mono (split_shamir_ok secret coeffs t n hv hsize)
  rintro r ⟨shares, rfl, hlen, m, hm, hsh⟩
  refine ⟨shares, rfl, ?_⟩
  intro J hJ hJn hJt bytes lens he thr hthr
  have hc : coeffs.length = secret.length * m.val := by rw [hm]; exact hv.2.2.2
  set sent := pick (shareList shares) J with hsentdef
  have hsent : ∀ q < J.length, ShamirShareOk secret coeffs m (J.getD q 0) (sent.getD q []) := by
    intro q hq; rw [pick_getD _ _ _ hq]; exact hsh _ (hJn _ (getD_mem_lt J q hq))
  obtain ⟨hin, hu, hX⟩ := shamir_input secret coeffs m hc sent J hJ
    (fun j hj => by have := hJn j hj; omega) hsent (pick_length _ _) sent (pick_length _ _)
    (fun q _ => ⟨rfl, rfl⟩) bytes lens he
  have hl := encodes_lens bytes lens sent _ he hu (by rw [pick_length]; omega)
  rw [pick_length] at hl
  obtain ⟨N, L, hN, hL, heq⟩ := combine_eq_shamir bytes lens thr J.length _ hin hl
  rw [heq]
  rw [← hN, ← hL] at hin
  have hteff : (thr.getD N).val = t.val ∨ (thr.getD N).val = N.val := by
    rcases hthr with h | h <;> subst h <;> simp
  have ht1 : 1 ≤ (thr.getD N).val := by rcases hteff with h | h <;> rw [h] <;> omega
  have htn : (thr.getD N).val ≤ N.val := by rcases hteff with h | h <;> rw [h] <;> omega
  have hLs : L.val - 2 = secret.length := by rw [hL]; omega
  have hon : OnPolys bytes N.val L.val (thr.getD N).val (bytePoly secret coeffs m.val) := by
    refine ⟨fun i hi => ?_, fun i hi j hj => ?_⟩
    · rw [bytePoly_length secret coeffs m.val i hc (by omega)]
      rcases hteff with h | h <;> rw [h] <;> omega
    · rw [hN] at hj
      obtain ⟨x, -, hXq, hs⟩ := hX j hj
      rw [← hL] at hXq
      rw [hXq]
      have hB := encodes_B bytes lens sent _ he hu j (2 + i) (by rw [pick_length]; exact hj)
        (by omega)
      rw [hL, hB, hs]
      have hd := share_at_data secret coeffs m x hc
      rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by simp), List.length_cons,
        List.length_cons, List.length_nil, show 2 + i - (0 + 1 + 1) = i by omega,
        ← List.getD_eq_getElem?_getD, hd.2 i (by omega)]
      rfl
  apply WP.spec_mono (combine_shamir_complete bytes N L thr _ hin ht1 htn hon)
  rintro res ⟨c, rfl, hbad, hsl, hsv⟩
  refine ⟨c, rfl, ?_, hbad⟩
  apply secret_eq_of_toGF _ _ (by rw [hsl, hLs])
  intro i hi
  have hi' : i < L.val - 2 := by rw [hLs]; simpa [Slice.length] using hi
  rw [hsv i hi', bytePoly, horner_cons_zero, gfList_getD_any]

/-! ### Corrupted shares -/

/-- Only changed shares can disagree with the honest polynomial. -/
theorem disagreements_le_changed (bytes : Slice U8) (lens : Slice Usize) (recv sent : List (List U8))
    (n len : Nat) (hrl : recv.length = n) (he : Encodes bytes lens recv)
    (hu : ∀ s ∈ recv, s.length = len) (f : List GF8) (i : Nat) (hi : i + 2 < len)
    (hsent : ∀ q < n, horner f (toGF (X bytes len q)) = toGF ((sent.getD q []).getD (2 + i) 0#u8)) :
    disagreements f (colPts (xsOf bytes n len) (ysOf bytes n len) (len - 2) i) ≤ changed recv sent := by
  rw [colPts_eq_map, xsOf_length, disagreements_map, changed, hrl]
  apply List.countP_mono_left
  intro q hq hdis
  simp only [List.mem_range] at hq
  simp only [bne_iff_ne, ne_eq, decide_eq_true_eq] at hdis ⊢
  intro heq
  apply hdis
  rw [xsOf_getD _ _ _ _ hq, ysOf_getD _ _ _ _ _ hq (by omega), hsent q hq,
    encodes_B bytes lens recv len he hu q (2 + i) (by omega) (by omega), heq]

/-- **Corrupted shares.** -/
theorem shamir_corrupted_proof (secret coeffs : Slice U8) (t n : Usize)
    (hv : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧ coeffs.length = secret.length * (t.val - 1))
    (hsize : secret.length + 2 ≤ Usize.max) :
    keyshare_core.sharing.split_shamir secret coeffs t n ⦃ r => ∃ shares, r = .Ok shares ∧
      ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → t.val ≤ J.length →
      ∀ recv : List (List U8), recv.length = J.length →
      (∀ q < J.length, (recv.getD q []).length = ((pick (shareList shares) J).getD q []).length ∧
        (recv.getD q []).take 2 = ((pick (shareList shares) J).getD q []).take 2) →
      changed recv (pick (shareList shares) J) ≤ (J.length - t.val) / 2 →
      ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens recv →
      ∀ c, keyshare_core.sharing.combine bytes lens (some t) = ok (.Ok c) →
        c.secret.val = secret.val ⦄ := by
  apply WP.spec_mono (split_shamir_ok secret coeffs t n hv hsize)
  rintro r ⟨shares, rfl, hlen, m, hm, hsh⟩
  refine ⟨shares, rfl, ?_⟩
  intro J hJ hJn hJt recv hrl hhdr hch bytes lens he c H
  have hc : coeffs.length = secret.length * m.val := by rw [hm]; exact hv.2.2.2
  set sent := pick (shareList shares) J with hsentdef
  have hsent : ∀ q < J.length, ShamirShareOk secret coeffs m (J.getD q 0) (sent.getD q []) := by
    intro q hq; rw [pick_getD _ _ _ hq]; exact hsh _ (hJn _ (getD_mem_lt J q hq))
  obtain ⟨hin, hu, hX⟩ := shamir_input secret coeffs m hc sent J hJ
    (fun j hj => by have := hJn j hj; omega) hsent (pick_length _ _) recv hrl hhdr bytes lens he
  have hl := encodes_lens bytes lens recv _ he hu (by rw [hrl]; omega)
  rw [hrl] at hl
  obtain ⟨N, L, hN, hL, heq⟩ := combine_eq_shamir bytes lens (some t) J.length _ hin hl
  rw [heq] at H
  have hin' := hin
  rw [← hN, ← hL] at hin'
  obtain ⟨-, -, hsl, hdec⟩ := combine_shamir_sound bytes N L (some t) c hin' H
  simp only [Option.getD_some] at hdec
  have hLs : L.val - 2 = secret.length := by rw [hL]; omega
  apply secret_eq_of_toGF _ _ (by rw [hsl, hLs])
  intro i hi
  have hi' : i < L.val - 2 := by rw [hLs]; simpa [Slice.length] using hi
  obtain ⟨g, hg1, hg2, hg3⟩ := hdec i hi'
  rw [hN, hL] at hg2
  have hfl := bytePoly_length secret coeffs m.val i hc (by simpa [Slice.length] using hi)
  have hsent' : ∀ q < J.length, horner (bytePoly secret coeffs m.val i)
      (toGF (X bytes (secret.length + 2) q)) = toGF ((sent.getD q []).getD (2 + i) 0#u8) := by
    intro q hq
    obtain ⟨x, -, hXq, hs⟩ := hX q hq
    rw [hXq, hs]
    have hd := share_at_data secret coeffs m x hc
    rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by simp), List.length_cons,
      List.length_cons, List.length_nil, show 2 + i - (0 + 1 + 1) = i by omega,
      ← List.getD_eq_getElem?_getD, hd.2 i (by simpa [Slice.length] using hi)]
    rfl
  have hdc := disagreements_le_changed bytes lens recv sent J.length (secret.length + 2) hrl he hu
    _ i (by simp [Slice.length] at hi ⊢; omega) hsent'
  have hpl : (colPts (xsOf bytes J.length (secret.length + 2)) (ysOf bytes J.length (secret.length + 2))
      (secret.length + 2 - 2) i).length = J.length := by rw [colPts_length, xsOf_length]
  have := berlekamp_welch_output_correct (colPts (xsOf bytes J.length (secret.length + 2))
    (ysOf bytes J.length (secret.length + 2)) (secret.length + 2 - 2) i)
    (bytePoly secret coeffs m.val i) g t.val
    (by rw [colPts_fst]; exact xsOf_nodup _ _ _ hin) (by rw [hfl, hm]; omega) hg1
    (by rw [hpl]; exact hJt) (by rw [hpl]; omega) (by rw [hpl]; rw [xsOf_length] at hg2; exact hg2) 0
  rw [hg3, this, bytePoly, horner_cons_zero, gfList_getD_any]

/-! ### Secrecy of `split_shamir` -/

/-- The point of share `j`: `j + 1` as a byte. -/
def ptOf (j : Nat) : U8 := ⟨BitVec.ofNat 8 (j + 1)⟩

theorem ptOf_val (j : Nat) (h : j < 255) : (ptOf j).val = j + 1 := by
  show (BitVec.ofNat 8 (j + 1)).toNat = j + 1
  rw [BitVec.toNat_ofNat]; exact Nat.mod_eq_of_lt (by omega)

theorem splitOutput_ok (shares : alloc.vec.Vec (alloc.vec.Vec U8)) :
    splitOutput (ok (.Ok shares)) = shareList shares := by
  simp [splitOutput]

/-- A byte-vector cast between equal lengths, as an equivalence. -/
def vecCast {a b : Nat} (h : a = b) : List.Vector U8 a ≃ List.Vector U8 b where
  toFun v := List.Vector.congr h v
  invFun v := List.Vector.congr h.symm v
  left_inv v := by cases v; rfl
  right_inv v := by cases v; rfl

@[simp] theorem vecCast_toList {a b : Nat} (h : a = b) (v : List.Vector U8 a) :
    (vecCast h v).toList = v.toList := by cases v; rfl

/-- **The holders of fewer than `t` Shamir shares learn nothing.** With valid
parameters, the view of any `J` with fewer than `t` (indices of) shares is
perfectly secret. -/
theorem shamir_view_perfect (L : Nat) (t n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hC : L * (t.val - 1) ≤ Usize.max) (hv : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255)
    (hsize : L + 2 ≤ Usize.max) (hJ : ∀ j ∈ J, j < n.val) (hJt : J.length < t.val) :
    PerfectlySecret (shamirView L t n J hL hC) := by
  obtain ⟨m, -, hm, -⟩ := spec_ok (UScalar.sub_spec (x := t) (y := 1#usize) (by simp; exact hv.1))
  have hmv : m.val = t.val - 1 := by simpa using hm
  have hLm : L * m.val ≤ Usize.max := by rw [hmv]; exact hC
  let xsJ := J.map ptOf
  let G : List (List U8) → List (List U8) := fun ds => (xsJ.zip ds).map (fun p => [1#u8, p.1] ++ p.2)
  have base := share_at_perfect L m xsJ hL hLm
    (by
      intro x hx
      obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hx
      intro h0
      have := ptOf_val j (by have := hJ j hj; omega)
      rw [h0] at this; simp at this)
    (by simp [xsJ]; omega)
  have T := PerfectlySecret.transport base id (vecCast (by rw [hmv])) G
  have e : shamirView L t n J hL hC = fun s c => G (codeView L m xsJ hL hLm (id s) (vecCast (by rw [hmv]) c)) := by
    funext s c
    have hsz : (toSlice s hL).length + 2 ≤ Usize.max := by simpa [toSlice, Slice.length] using hsize
    obtain ⟨r, hr, shares, rfl, hl, m', hm', hsh⟩ := spec_ok (split_shamir_ok (toSlice s hL) (toSlice c hC) t n
      ⟨hv.1, hv.2.1, hv.2.2, by simp [toSlice, Slice.length]⟩ hsz)
    have hmm : m' = m := UScalar.eq_of_val_eq (by rw [hm', hmv])
    subst hmm
    simp only [shamirView, hr, splitOutput_ok, codeView, id, G, xsJ, pick]
    apply List.ext_getElem
    · simp
    intro q h1 h2
    have hq : q < J.length := by simpa using h1
    have hjn := hJ J[q] (List.getElem_mem _)
    obtain ⟨x, hx, hsx⟩ := hsh J[q] hjn
    have hxp : x = ptOf J[q] := UScalar.eq_of_val_eq (by rw [hx, ptOf_val _ (by omega)])
    subst hxp
    simp only [List.getElem_map, List.getElem_zip]
    rw [hsx]
    congr 2
  rw [e]; exact T

/-! ### XOR -/

theorem gf_add_self (a : GF8) : a + a = 0 := by
  apply GF8.ext; show a.val ^^^ a.val = (GF8.ofParity 0).val; simp [GF8.ofParity]

theorem gf_perm_sum {l l' : List GF8} (h : l.Perm l') : l.sum = l'.sum := by
  induction h with
  | nil => rfl
  | cons x _ ih => simp [List.sum_cons, ih]
  | swap x y l => simp [List.sum_cons]; grind
  | trans _ _ ih1 ih2 => rw [ih1, ih2]

theorem perm_range (J : List Nat) (n : Nat) (hJ : J.Nodup) (hJn : ∀ j ∈ J, j < n)
    (hl : J.length = n) : J.Perm (List.range n) :=
  (List.subperm_of_subset hJ (fun j hj => List.mem_range.mpr (hJn j hj))).perm_of_length_le
    (by simp [hl])

/-- What `split_xor` returns, under valid parameters. -/
theorem split_xor_ok (secret randoms : Slice U8) (n : Usize)
    (hv : 1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length)
    (hsize : secret.length + 1 ≤ Usize.max) :
    keyshare_core.sharing.split_xor secret randoms n ⦃ r =>
      ∃ shares, r = .Ok shares ∧ (shareList shares).length = n.val ∧
        (∀ q < n.val - 1, (shareList shares).getD q [] = 0#u8 :: row randoms.val secret.length q) ∧
        (shareList shares).getD (n.val - 1) [] =
          0#u8 :: outVal (keyshare_core.xor.last_share secret randoms) ⦄ := by
  have hover : (n.val - 1) * secret.length ≤ Usize.max := by
    rw [← hv.2]; simp [Slice.length]
  apply WP.spec_mono (split_xor_spec secret randoms n hsize hover)
  intro r hr
  cases r with
  | Ok shares =>
    obtain ⟨_, _, hl, hrows, hlast⟩ := hr
    exact ⟨shares, rfl, by simpa [shareList] using hl, fun q hq => by simpa [shareList, vals] using hrows q hq,
      by simpa [shareList, vals] using hlast⟩
  | Err e => exact absurd hv hr

/-- The data of XOR share `j`, byte `k`, as a field element. -/
theorem xor_share_byte (secret randoms : Slice U8) (n : Nat) (shares : List (List U8))
    (hn : 1 ≤ n) (hR : randoms.length = (n - 1) * secret.length)
    (hrows : ∀ q < n - 1, shares.getD q [] = 0#u8 :: row randoms.val secret.length q)
    (hlast : shares.getD (n - 1) [] = 0#u8 :: outVal (keyshare_core.xor.last_share secret randoms)) :
    (∀ j < n, (shares.getD j []).length = secret.length + 1 ∧ (shares.getD j []).getD 0 0#u8 = 0#u8) ∧
    ∀ k < secret.length,
      ((List.range n).map (fun j => toGF ((shares.getD j []).getD (1 + k) 0#u8))).sum =
        (gfList secret.val).getD k 0 := by
  obtain ⟨tail, htail, ht1, ht2⟩ := spec_ok (last_share_spec secret randoms)
  rw [htail, outVal_ok] at hlast
  constructor
  · intro j hj
    by_cases hjl : j < n - 1
    · rw [hrows j hjl]; simp [row]
    · have : j = n - 1 := by omega
      subst this; rw [hlast]; simp; simpa using ht1
  intro k hk
  have hL : 0 < secret.length := by omega
  have hsplit : List.range n = List.range (n - 1) ++ [n - 1] := by
    rw [← List.range_succ]; congr 1; omega
  rw [hsplit, List.map_append, List.map_singleton, sum_append_single, hlast]
  simp only [List.getD_cons_succ, show 1 + k = k + 1 by omega]
  rw [ht2 k hk]
  rw [show randoms.length / secret.length = n - 1 by rw [hR, Nat.mul_div_cancel _ hL],
    colSum_eq_sum _ _ _ _ 0 (Nat.zero_le _), Nat.sub_zero, ← List.range_eq_range']
  have hrow : (List.range (n - 1)).map (fun j => toGF ((shares.getD j []).getD (k + 1) 0#u8)) =
      (List.range (n - 1)).map (fun r => (gfList randoms.val).getD (r * secret.length + k) 0) := by
    apply List.map_congr_left
    intro j hj
    simp only [List.mem_range] at hj
    rw [hrows j hj, gfList_getD_any]
    simp [row, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hk]
  rw [hrow]
  generalize ((List.range (n - 1)).map (fun r => (gfList randoms.val).getD (r * secret.length + k) 0)).sum = A
  have h2 := gf_add_self A
  grind

theorem map_range_getD (J : List Nat) (h : Nat → GF8) :
    (List.range J.length).map (fun q => h (J.getD q 0)) = J.map h := by
  apply List.ext_getElem
  · simp
  intro q h1 h2
  simp only [List.getElem_map, List.getElem_range]
  rw [List.getD_eq_getElem _ _ (by simpa using h1)]

/-- **XOR round trip.** -/
theorem xor_round_trip_proof (secret randoms : Slice U8) (n : Usize)
    (hv : 1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length)
    (hsize : secret.length + 1 ≤ Usize.max) :
    keyshare_core.sharing.split_xor secret randoms n ⦃ r => ∃ shares, r = .Ok shares ∧
      ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → J.length = n.val →
      ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens (pick (shareList shares) J) →
      ∀ thr : Option Usize, (∀ t, thr = some t → t.val ≤ n.val) →
        keyshare_core.sharing.combine bytes lens thr ⦃ res => ∃ c, res = .Ok c ∧
          c.secret.val = secret.val ∧ c.bad_shares.val = [] ⦄ ⦄ := by
  apply WP.spec_mono (split_xor_ok secret randoms n hv hsize)
  rintro r ⟨shares, rfl, hlen, hrows, hlast⟩
  refine ⟨shares, rfl, ?_⟩
  intro J hJ hJn hJl bytes lens he thr hthr
  obtain ⟨hshape, hsum⟩ := xor_share_byte secret randoms n.val (shareList shares) hv.1 hv.2 hrows hlast
  set sent := pick (shareList shares) J with hsentdef
  have hu : ∀ s ∈ sent, s.length = secret.length + 1 := by
    intro s hs
    obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hs
    exact (hshape j (hJn j hj)).1
  have hsl : sent.length = J.length := pick_length _ _
  have hB : ∀ q < J.length, ∀ k < secret.length + 1,
      B bytes (secret.length + 1) q k = ((shareList shares).getD (J.getD q 0) []).getD k 0#u8 := by
    intro q hq k hk
    rw [encodes_B bytes lens sent _ he hu q k (by omega) hk, pick_getD _ _ _ hq]
  have hin : XorInput bytes J.length (secret.length + 1) := by
    refine ⟨by omega, by rw [encodes_size bytes lens sent _ he hu, hsl], fun q hq => ?_⟩
    rw [hB q hq 0 (by omega)]
    exact (hshape _ (hJn _ (getD_mem_lt J q hq))).2
  have hl := encodes_lens bytes lens sent _ he hu (by rw [hsl, hJl]; exact hv.1)
  rw [hsl] at hl
  obtain ⟨N, L, hN, hL, heq⟩ := combine_eq_xor bytes lens thr J.length _ hin hl
  rw [heq]
  have hin' := hin
  rw [← hN, ← hL] at hin'
  apply WP.spec_mono (combine_xor_spec bytes N L thr hin' (fun t ht => by
    rw [hN, hJl]; exact hthr t ht))
  rintro res ⟨c, rfl, hbad, hsl', hsv⟩
  refine ⟨c, rfl, ?_, hbad⟩
  have hLs : L.val - 1 = secret.length := by rw [hL]; omega
  apply secret_eq_of_toGF _ _ (by rw [hsl', hLs])
  intro k hk
  have hk' : k < secret.length := by simpa [Slice.length] using hk
  rw [hsv k (by omega), ← gfList_getD_any, ← hsum k hk']
  rw [hN, hL]
  have : (List.range J.length).map (fun q => toGF (B bytes (secret.length + 1) q (1 + k))) =
      J.map (fun j => toGF (((shareList shares).getD j []).getD (1 + k) 0#u8)) := by
    apply List.ext_getElem
    · simp
    intro q h1 h2
    have hq : q < J.length := by simpa using h1
    simp only [List.getElem_map, List.getElem_range]
    rw [hB q hq (1 + k) (by omega), List.getD_eq_getElem _ _ hq]
  rw [this, ← hJl]
  exact gf_perm_sum ((perm_range J J.length hJ (by rw [hJl]; exact hJn) rfl).map _)

/-- **Missing any one XOR share, the holders learn nothing.** -/
theorem xor_view_perfect (L : Nat) (n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hR : (n.val - 1) * L ≤ Usize.max) (hn : 1 ≤ n.val) (hsize : L + 1 ≤ Usize.max)
    (hJ : ∀ j ∈ J, j < n.val) (hmiss : ∃ i < n.val, i ∉ J) :
    PerfectlySecret (KeyshareSpec.xorView L n J hL hR) := by
  obtain ⟨i, hi, hiJ⟩ := hmiss
  have base := last_share_perfect L (n.val - 1) J i (by omega) hiJ hL hR
  have T := PerfectlySecret.transport base id (Equiv.refl _) (List.map (fun d => 0#u8 :: d))
  have e : KeyshareSpec.xorView L n J hL hR = fun s r =>
      (codeXorView L (n.val - 1) J hL hR (id s) (Equiv.refl _ r)).map (fun d => 0#u8 :: d) := by
    funext s r
    have hsz : (toSlice s hL).length + 1 ≤ Usize.max := by simpa [toSlice, Slice.length] using hsize
    obtain ⟨res, hres, shares, rfl, hl, hrows, hlast⟩ := spec_ok (split_xor_ok (toSlice s hL) (toSlice r hR) n
      ⟨hn, by simp [toSlice, Slice.length]⟩ hsz)
    simp only [KeyshareSpec.xorView, hres, splitOutput_ok, codeXorView, id, Equiv.refl_apply, pick, List.map_map]
    apply List.map_congr_left
    intro j hj
    have hjn := hJ j hj
    simp only [Function.comp]
    by_cases hjl : j < n.val - 1
    · rw [hrows j hjl, if_pos hjl]
      simp [row, toSlice]
    · have : j = n.val - 1 := by omega
      subst this
      rw [hlast, if_neg hjl, if_pos rfl]
      rfl
  rw [e]; exact T

/-! ### Shapes -/

theorem split_shamir_shape_proof (secret coeffs : Slice U8) (t n : Usize)
    (hsize : secret.length + 2 ≤ Usize.max) (hover : secret.length * (t.val - 1) ≤ Usize.max) :
    keyshare_core.sharing.split_shamir secret coeffs t n ⦃ r =>
      match r with
      | .Ok shares => (1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
            coeffs.length = secret.length * (t.val - 1)) ∧
          (shareList shares).length = n.val ∧
          ∀ j < n.val, ((shareList shares).getD j []).length = secret.length + 2 ∧
            (((shareList shares).getD j []).take 2).map (·.val) = [1, j + 1]
      | .Err _ => ¬ (1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧
            coeffs.length = secret.length * (t.val - 1)) ⦄ := by
  apply WP.spec_mono (split_shamir_spec secret coeffs t n hsize hover)
  intro r hr
  cases r with
  | Ok shares =>
    obtain ⟨h1, h2, h3, h4, hl, m, hm, hq⟩ := hr
    refine ⟨⟨h1, h2, h3, h4⟩, by simpa [shareList] using hl, fun j hj => ?_⟩
    obtain ⟨x, hx, hs⟩ := hq j hj
    have hc : coeffs.length = secret.length * m.val := by rw [hm]; exact h4
    have hs' : (shareList shares).getD j [] = [1#u8, x] ++
        outVal (keyshare_core.shamir.share_at secret coeffs m x) := by simpa [shareList, vals] using hs
    rw [hs']
    refine ⟨by simp [(share_at_data secret coeffs m x hc).1], ?_⟩
    simp [hx]
  | Err e => exact hr

theorem split_xor_shape_proof (secret randoms : Slice U8) (n : Usize)
    (hsize : secret.length + 1 ≤ Usize.max) (hover : (n.val - 1) * secret.length ≤ Usize.max) :
    keyshare_core.sharing.split_xor secret randoms n ⦃ r =>
      match r with
      | .Ok shares => (1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length) ∧
          (shareList shares).length = n.val ∧
          ∀ j < n.val, ((shareList shares).getD j []).length = secret.length + 1 ∧
            (((shareList shares).getD j []).take 1).map (·.val) = [0]
      | .Err _ => ¬ (1 ≤ n.val ∧ randoms.length = (n.val - 1) * secret.length) ⦄ := by
  apply WP.spec_mono (split_xor_spec secret randoms n hsize hover)
  intro r hr
  cases r with
  | Ok shares =>
    obtain ⟨h1, h2, hl, hrows, hlast⟩ := hr
    have hrows' : ∀ q < n.val - 1, (shareList shares).getD q [] = 0#u8 :: row randoms.val secret.length q :=
      fun q hq => by simpa [shareList, vals] using hrows q hq
    have hlast' : (shareList shares).getD (n.val - 1) [] =
        0#u8 :: outVal (keyshare_core.xor.last_share secret randoms) := by
      simpa [shareList, vals] using hlast
    obtain ⟨hshape, -⟩ := xor_share_byte secret randoms n.val (shareList shares) h1 h2 hrows' hlast'
    refine ⟨⟨h1, h2⟩, by simpa [shareList] using hl, fun j hj => ⟨(hshape j hj).1, ?_⟩⟩
    have hz := (hshape j hj).2
    have hl1 := (hshape j hj).1
    generalize (shareList shares).getD j [] = sj at hz hl1 ⊢
    cases sj with
    | nil => simp at hl1
    | cons a rest => simp at hz ⊢; rw [hz]; rfl
  | Err e => exact hr

/-! ### The line code -/

theorem encLines_length (P : List U8) (bytes k p : Nat) (hk : 0 < k) :
    (encLines P bytes k p).length = totalLines bytes k p * 20 := by
  unfold encLines
  rw [encBlocks_length P bytes k p hk _ le_rfl,
    show min (numBlocks bytes k * k) (dataLines bytes) = dataLines bytes by
      have := blocks_cover bytes k hk; omega]
  rfl

/-- **Erasures.** -/
theorem fec_round_trip_proof (payload : Slice U8) (k p : Usize)
    (hlay : 0 < payload.length ∧ 0 < k.val ∧ k.val + p.val ≤ 255)
    (hsize : 256 * (payload.length + 20) ≤ Usize.max) :
    keyshare_core.fec.encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      lines.val.length = totalLines payload.length k.val p.val * 20 ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        recv.length = totalLines payload.length k.val p.val * 20 →
        present.length = totalLines payload.length k.val p.val →
        (∀ i < totalLines payload.length k.val p.val, present.val.getD i false = true →
          lineAt recv.val i = lineAt lines.val i) →
        (∀ b < numBlocks payload.length k.val,
          blockData payload.length k.val b ≤ readIn present.val payload.length k.val p.val b) →
        keyshare_core.fec.decode recv present (Slice.len payload) k p ⦃ res =>
          ∃ d, res = .Ok d ∧ d.payload.val = payload.val ∧ d.corrected.val = [] ⦄ ⦄ := by
  apply WP.spec_mono (encode_spec payload k p hlay hsize)
  rintro r ⟨lines, rfl, hl⟩
  refine ⟨lines, rfl, by rw [hl, encLines_length _ _ _ _ hlay.2.1], ?_⟩
  intro recv present hrl hpl hhon henough
  have hbytes : (Slice.len payload).val = payload.length := by simp
  apply decode_complete payload.val recv present (Slice.len payload) k p (by simp [Slice.length])
    (by rw [hbytes]; exact hlay) (by rw [hbytes]; exact hsize) (by rw [hbytes]; exact hrl)
    (by rw [hbytes]; exact hpl) ?_ (by rw [hbytes]; exact henough)
  intro i hi hpr c hc
  rw [hbytes] at hi
  have := congrArg (fun l => l.getD c 0#u8) (hhon i hi hpr)
  simp only [lineAt, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hc,
    Option.map_some, Option.getD_some] at this
  rw [List.getD_eq_getElem?_getD, this, ← List.getD_eq_getElem?_getD, hl, hbytes]

/-- **Wrong lines.** -/
theorem fec_corrupted_proof (payload : Slice U8) (k p : Usize)
    (hlay : 0 < payload.length ∧ 0 < k.val ∧ k.val + p.val ≤ 255)
    (hsize : 256 * (payload.length + 20) ≤ Usize.max) :
    keyshare_core.fec.encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        (∀ b < numBlocks payload.length k.val,
          wrongLines lines.val recv.val present.val payload.length k.val p.val b ≤
            (readIn present.val payload.length k.val p.val b - blockData payload.length k.val b) / 2) →
        ∀ d, keyshare_core.fec.decode recv present (Slice.len payload) k p = ok (.Ok d) →
          d.payload.val = payload.val ⦄ := by
  apply WP.spec_mono (encode_spec payload k p hlay hsize)
  rintro r ⟨lines, rfl, hl⟩
  refine ⟨lines, rfl, ?_⟩
  intro recv present hw d H
  have hbytes : (Slice.len payload).val = payload.length := by simp
  apply fec_decode_correct payload.val recv present (Slice.len payload) k p d (by simp [Slice.length])
    (by rw [hbytes]; exact hsize) ?_ H
  intro b hb
  rw [hbytes] at hb ⊢
  have := hw b hb
  rw [hl] at this
  exact this

/-! ### The container -/

theorem container_round_trip_proof {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (plaintext material id iv : Slice U8)
    (hm : material.length = 32) (hid : id.length = 5) (hiv : iv.length = 16)
    (hsize : plaintext.length + 200 ≤ Usize.max) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      keyshare_core.container.open inst p (alloc.vec.Vec.deref c) material ⦃ r =>
        ∃ v, r = .Ok v ∧ v.val = plaintext.val ⦄ ⦄ := by
  obtain ⟨c, hc, -⟩ := spec_ok (seal_spec inst p hp plaintext material id iv hid hiv hsize)
  rw [hc]
  simp only [WP.spec_ok]
  exact open_seal inst p hp plaintext material id iv hm hid hiv hsize c hc

theorem container_canonical_proof {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (sealed material : Slice U8) (v : alloc.vec.Vec U8)
    (hsize : sealed.length + 200 ≤ Usize.max)
    (H : keyshare_core.container.open inst p sealed material = ok (.Ok v))
    (plaintext id iv : Slice U8) (hpt : plaintext.val = v.val)
    (hid : id.val = (sealed.val.drop 4).take 5) (hiv : iv.val = (sealed.val.drop 9).take 16) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c => c.val = sealed.val ⦄ :=
  open_canonical inst p hp sealed material v hsize H plaintext id iv hpt hid hiv

/-- **The pipeline.** -/
theorem pipeline_proof {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (plaintext material id iv coeffs : Slice U8) (t n : Usize)
    (hm : material.length = 32) (hid : id.length = 5) (hiv : iv.length = 16)
    (hsize : plaintext.length + 200 ≤ Usize.max)
    (hvalid : 1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧ coeffs.length = material.length * (t.val - 1)) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      keyshare_core.sharing.split_shamir material coeffs t n ⦃ r => ∃ shares, r = .Ok shares ∧
        ∀ J : List Nat, J.Nodup → (∀ j ∈ J, j < n.val) → t.val ≤ J.length →
        ∀ (bytes : Slice U8) (lens : Slice Usize), Encodes bytes lens (pick (shareList shares) J) →
          keyshare_core.sharing.combine bytes lens (some t) ⦃ res => ∃ cm, res = .Ok cm ∧
            keyshare_core.container.open inst p (alloc.vec.Vec.deref c)
              (alloc.vec.Vec.deref cm.secret) ⦃ o => ∃ v, o = .Ok v ∧ v.val = plaintext.val ⦄ ⦄ ⦄ ⦄ := by
  have hrt := container_round_trip_proof inst p hp plaintext material id iv hm hid hiv hsize
  apply WP.spec_mono hrt
  intro c hc
  apply WP.spec_mono (shamir_round_trip_proof material coeffs t n hvalid (by simp [Slice.length] at hm ⊢; omega))
  rintro r ⟨shares, rfl, hall⟩
  refine ⟨shares, rfl, fun J hJ hJn hJt bytes lens he => ?_⟩
  apply WP.spec_mono (hall J hJ hJn hJt bytes lens he (some t) (Or.inl rfl))
  rintro res ⟨cm, rfl, hsec, -⟩
  refine ⟨cm, rfl, ?_⟩
  have : alloc.vec.Vec.deref cm.secret = material := Slice.ext _ _ (by rw [deref_val, hsec])
  rw [this]; exact hc

end KeyshareCode
