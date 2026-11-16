/-
  `poly::dot`, `poly::lagrange_at` and `poly::interpolate_at` compute the
  Lagrange formula of V2 over GF8.
-/
import CodeProofs.Poly

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare

namespace KeyshareCode

theorem gfList_getD (l : List U8) (k : Nat) (h : k < l.length) :
    (gfList l).getD k 0 = toGF l[k] := by
  simp [gfList, List.getD_eq_getElem?_getD, h]

@[step]
theorem gf_inv_spec (a : U8) :
    keyshare_core.gf.inv a ⦃ v => toGF v = (toGF a)⁻¹ ⦄ := by
  rw [gf_inv_eq]; simp; rfl

@[simp] theorem toGF_zero : toGF 0#u8 = 0 := rfl
@[simp] theorem toGF_one : toGF 1#u8 = 1 := rfl

/-! ### `poly::dot` -/

/-- `∑_{j ≤ k < n} a[k] * b[k]`. -/
def dotRange (a b : List GF8) (j n : Nat) : GF8 :=
  if j < n then a.getD j 0 * b.getD j 0 + dotRange a b (j + 1) n else 0
termination_by n - j

theorem dotRange_step (a b : List GF8) (j n : Nat) (h : j < n) :
    dotRange a b j n = a.getD j 0 * b.getD j 0 + dotRange a b (j + 1) n := by
  rw [dotRange, if_pos h]

theorem dotRange_end (a b : List GF8) (j n : Nat) (h : ¬ j < n) : dotRange a b j n = 0 := by
  rw [dotRange, if_neg h]

theorem dot_loop_spec (a b : Slice U8) (n : Usize) (acc : U8) (j : Usize)
    (hna : n.val ≤ a.length) (hnb : n.val ≤ b.length) :
    keyshare_core.poly.dot_loop a b n acc j ⦃ v =>
      toGF v = toGF acc + dotRange (gfList a.val) (gfList b.val) j.val n.val ⦄ := by
  unfold keyshare_core.poly.dot_loop
  if h : j < n then
    simp only [h, ite_true]
    have hj : j.val < n.val := by scalar_tac
    step as ⟨ai, hai⟩
    step as ⟨bi, hbi⟩
    step as ⟨p, hp⟩
    step as ⟨r, hr⟩
    step as ⟨j1, hj1⟩
    step with dot_loop_spec a b n r j1 hna hnb as ⟨v, hv⟩
    have hr' : r = acc ^^^ p := by scalar_tac
    rw [hv, hr', toGF_xor, hp, hai, hbi]
    conv => rhs; rw [dotRange, if_pos hj]
    simp only [Slice.length] at hna hnb
    rw [gfList_getD _ _ (by omega), gfList_getD _ _ (by omega), hj1]
    grind
  else
    simp only [h, ite_false]
    have hj : ¬ j.val < n.val := by scalar_tac
    rw [dotRange, if_neg hj]; simp; ext1; simp
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

/-- **`poly::dot`** is `∑_k a[k] * b[k]` over the common length. -/
@[step]
theorem dot_spec (a b : Slice U8) :
    keyshare_core.poly.dot a b ⦃ v =>
      toGF v = dotRange (gfList a.val) (gfList b.val) 0 (min a.length b.length) ⦄ := by
  unfold keyshare_core.poly.dot
  if h : Slice.len a < Slice.len b then
    simp only [h, ite_true]
    step with dot_loop_spec a b (Slice.len a) 0#u8 0#usize (by simp) (by scalar_tac) as ⟨v, hv⟩
    rw [hv]
    have : min a.length b.length = a.length := by scalar_tac
    rw [this, toGF_zero]; ext1; simp
  else
    simp only [h, ite_false]
    step with dot_loop_spec a b (Slice.len b) 0#u8 0#usize (by scalar_tac) (by simp) as ⟨v, hv⟩
    rw [hv]
    have : min a.length b.length = b.length := by scalar_tac
    rw [this, toGF_zero]; ext1; simp

/-! ### `poly::lagrange_at` -/

/-- `∏_{m ≤ k < n, k ≠ j} g(xs[k])`, multiplied in index order. -/
def prodRange (xs : List GF8) (g : GF8 → GF8) (j m n : Nat) : GF8 :=
  if m < n then (if m ≠ j then g (xs.getD m 0) else 1) * prodRange xs g j (m + 1) n else 1
termination_by n - m

theorem prodRange_step (xs : List GF8) (g : GF8 → GF8) (j m n : Nat) (h : m < n) :
    prodRange xs g j m n = (if m ≠ j then g (xs.getD m 0) else 1) * prodRange xs g j (m + 1) n := by
  rw [prodRange, if_pos h]

theorem prodRange_end (xs : List GF8) (g : GF8 → GF8) (j m n : Nat) (h : ¬ m < n) :
    prodRange xs g j m n = 1 := by
  rw [prodRange, if_neg h]

theorem lagrange_inner_spec (xs : Slice U8) (x : U8) (n j : Usize) (num den : U8) (m : Usize)
    (hn : n.val ≤ xs.length) (hj : j.val < n.val) :
    keyshare_core.poly.lagrange_at_loop0_loop0 xs x n j num den m ⦃ p =>
      toGF p.1 = toGF num * prodRange (gfList xs.val) (fun y => toGF x + y) j.val m.val n.val ∧
      toGF p.2 = toGF den * prodRange (gfList xs.val)
        (fun y => (gfList xs.val).getD j.val 0 + y) j.val m.val n.val ⦄ := by
  unfold keyshare_core.poly.lagrange_at_loop0_loop0
  simp only [Slice.length] at hn
  if h : m < n then
    simp only [h, ite_true]
    have hm : m.val < n.val := by scalar_tac
    have hm1 : m.val + 1 ≤ Usize.max := by scalar_tac
    if hmj : m = j then
      subst hmj
      simp only [bne_self_eq_false, Bool.false_eq_true, ite_false, bind_tc_ok]
      step as ⟨m1, hm1'⟩
      step with lagrange_inner_spec xs x n m num den m1 (by omega) hj as ⟨q, hq1, hq2⟩
      rw [prodRange_step _ _ _ _ _ hm, prodRange_step _ _ _ _ _ hm, if_neg (by simp)]
      rw [hq1, hq2, hm1']
      constructor <;> grind
    else
      have hmj' : (m != j) = true := by simp [hmj]
      simp only [hmj', ite_true]
      have hmjv : m.val ≠ j.val := by intro e; exact hmj (by scalar_tac)
      step as ⟨xm, hxm⟩
      step as ⟨d1, hd1⟩
      step as ⟨num2, hnum2⟩
      step as ⟨xj, hxj⟩
      step as ⟨d2, hd2⟩
      step as ⟨den2, hden2⟩
      step as ⟨m1, hm1'⟩
      step with lagrange_inner_spec xs x n j num2 den2 m1 (by omega) hj as ⟨q, hq1, hq2⟩
      have hd1' : d1 = x ^^^ xm := by scalar_tac
      have hd2' : d2 = xj ^^^ xm := by scalar_tac
      rw [prodRange_step _ _ _ _ _ hm, prodRange_step _ _ _ _ _ hm, if_pos hmjv]
      rw [hq1, hq2, hm1', hnum2, hden2, hd1', hd2', toGF_xor, toGF_xor, hxm, hxj,
        gfList_getD _ _ (by omega), gfList_getD _ _ (by omega)]
      constructor <;> grind
  else
    simp only [h, ite_false]
    have hm : ¬ m.val < n.val := by scalar_tac
    rw [prodRange_end _ _ _ _ _ hm, prodRange_end _ _ _ _ _ hm]; simp; constructor <;> ext1 <;> simp [mulSpec_one]
termination_by n.val - m.val
decreasing_by all_goals scalar_tac

/-- The Lagrange basis value for point `k` at `x`, as `lagrange_at` computes it:
`∏_{m ≠ k} (x - xs[m]) · (∏_{m ≠ k} (xs[k] - xs[m]))⁻¹`. -/
def basis (xs : List GF8) (x : GF8) (n k : Nat) : GF8 :=
  prodRange xs (fun y => x + y) k 0 n * (prodRange xs (fun y => xs.getD k 0 + y) k 0 n)⁻¹

theorem lagrange_outer_spec (xs : Slice U8) (x : U8) (n : Usize) (l : alloc.vec.Vec U8)
    (j : Usize) (hn : n.val ≤ xs.length) (hl : l.length = n.val) (hj : j.val ≤ n.val) :
    keyshare_core.poly.lagrange_at_loop0 xs x n l j ⦃ l' =>
      l'.length = n.val ∧ ∀ k < n.val, toGF (l'.val.getD k 0#u8) =
        if k < j.val then toGF (l.val.getD k 0#u8) else basis (gfList xs.val) (toGF x) n.val k ⦄ := by
  unfold keyshare_core.poly.lagrange_at_loop0
  if h : j < n then
    simp only [h, ite_true]
    have hjn : j.val < n.val := by scalar_tac
    step with lagrange_inner_spec xs x n j 1#u8 1#u8 0#usize hn hjn as ⟨num, den, hnum, hden⟩
    step as ⟨iv, hiv⟩
    step as ⟨b, hb⟩
    step as ⟨old, back, hold, hback⟩
    subst hback
    step as ⟨j1, hj1⟩
    have hlen' : (l.set j b).length = n.val := by simp [hl]
    step with lagrange_outer_spec xs x n (l.set j b) j1 hn hlen' (by omega) as ⟨l', hl'1, hl'2⟩
    refine ⟨hl'1, fun k hk => ?_⟩
    rw [hl'2 k hk, hj1]
    have hnum' : toGF num = prodRange (gfList xs.val) (fun y => toGF x + y) j.val 0 n.val := by
      rw [hnum, toGF_one, Semiring.one_mul]
    have hden' : toGF den = prodRange (gfList xs.val) (fun y => (gfList xs.val).getD j.val 0 + y)
        j.val 0 n.val := by rw [hden, toGF_one, Semiring.one_mul]
    by_cases hkj : k < j.val
    · rw [if_pos (by omega), if_pos hkj]
      simp [List.getD_eq_getElem?_getD, List.getElem?_set, show j.val ≠ k by omega]
    · by_cases hk' : k = j.val
      · subst hk'
        rw [if_pos (by omega), if_neg hkj]
        have hjl : j.val < l.val.length := by simp at hl; omega
        simp [List.getD_eq_getElem?_getD, List.getElem?_set, hjl]
        rw [hb, hiv, hnum', hden', basis]
      · rw [if_neg (by omega), if_neg hkj]
  else
    simp only [h, ite_false]
    have hjn : j.val = n.val := by scalar_tac
    simp only [WP.spec_ok]
    refine ⟨hl, fun k hk => ?_⟩
    rw [if_pos (by omega)]
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

/-- **`poly::lagrange_at`** returns the Lagrange basis values at `x`. -/
@[step]
theorem lagrange_at_spec (xs : Slice U8) (x : U8) :
    keyshare_core.poly.lagrange_at xs x ⦃ l =>
      l.length = xs.length ∧ ∀ k < xs.length,
        toGF (l.val.getD k 0#u8) = basis (gfList xs.val) (toGF x) xs.length k ⦄ := by
  unfold keyshare_core.poly.lagrange_at
  step as ⟨l, hl⟩
  step with lagrange_outer_spec xs x (Slice.len xs) l 0#usize (by simp) (by simp [hl]) (by simp)
    as ⟨l', hl'1, hl'2⟩
  refine ⟨by simpa using hl'1, fun k hk => ?_⟩
  have := hl'2 k (by simpa using hk)
  simpa using this

theorem dotRange_congr (a b b' : List GF8) (j n : Nat)
    (h : ∀ k, j ≤ k → k < n → b.getD k 0 = b'.getD k 0) :
    dotRange a b j n = dotRange a b' j n := by
  induction h' : n - j generalizing j with
  | zero => rw [dotRange_end _ _ _ _ (by omega), dotRange_end _ _ _ _ (by omega)]
  | succ d ih =>
    rw [dotRange_step a b j n (by omega), dotRange_step a b' j n (by omega),
      h j (by omega) (by omega), ih (j + 1) (fun k hk1 hk2 => h k (by omega) hk2) (by omega)]

/-- **`poly::interpolate_at`** returns `∑_k ys[k] · basis_k(x)`, over the
points it has values for. -/
@[step]
theorem interpolate_at_spec (xs ys : Slice U8) (x : U8) :
    keyshare_core.poly.interpolate_at xs ys x ⦃ v =>
      toGF v = dotRange (gfList ys.val) ((List.range xs.length).map
        (basis (gfList xs.val) (toGF x) xs.length)) 0 (min ys.length xs.length) ⦄ := by
  unfold keyshare_core.poly.interpolate_at
  step with lagrange_at_spec xs x as ⟨l, hl1, hl2⟩
  step as ⟨v, hv⟩
  have hd : (alloc.vec.Vec.deref l).val = l.val := by simp [alloc.vec.Vec.deref]
  rw [hd] at hv
  rw [hv]
  have hlen : (alloc.vec.Vec.deref l).length = xs.length := by
    simp only [Slice.length, hd]; simpa using hl1
  rw [hlen]
  apply dotRange_congr
  intro k _ hk
  have hkx : k < xs.length := (Nat.lt_min.mp hk).2
  have hkl : k < l.val.length := by
    have e : l.val.length = xs.val.length := by simpa using hl1
    rw [e]; simpa [Slice.length] using hkx
  have := hl2 k hkx
  simp only [gfList, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hkx,
    Option.map_some, Option.getD_some] at this ⊢
  simp [hkl] at this ⊢
  exact this

end KeyshareCode
