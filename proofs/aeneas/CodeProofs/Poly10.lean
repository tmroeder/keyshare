/-
  The extracted `poly10` code (polynomials over GF(2^10) for the code within
  each printed line) computes the V2 mathematics over GF10: Horner
  evaluation, the Lagrange formula, and Berlekamp–Welch's soundness. A copy
  of Poly.lean, Lagrange.lean, Bridge.lean and BW.lean for `u16` symbols, in
  the namespace `KeyshareCode.P10`.
-/
import KeyshareCore
import CodeProofs.Field10

open Aeneas Aeneas.Std Result Lean.Grind
open Keyshare KeyshareV2

namespace KeyshareCode.P10

/-- A slice of symbols as a list of field elements. -/
def gfList (l : List U16) : List GF10 := l.map toGF10

theorem deref_val (l : alloc.vec.Vec U16) : (alloc.vec.Vec.deref l).val = l.val := by
  simp [alloc.vec.Vec.deref]

@[step]
theorem gf_mul_spec (a b : U16) :
    keyshare_core.gf10.mul a b ⦃ v => toGF10 v = toGF10 a * toGF10 b ⦄ := by
  rw [gf10_mul_eq]; simp only [WP.spec_ok]; exact toGF10_mulSpec a b

@[step]
theorem gf_inv_spec (a : U16) :
    keyshare_core.gf10.inv a ⦃ v => toGF10 v = (toGF10 a)⁻¹ ⦄ := by
  rw [gf10_inv_eq]; simp only [WP.spec_ok]; exact toGF10_invSpec a

/-! ### Horner evaluation of a prefix -/

variable {F : Type} [Lean.Grind.Field F]

theorem horner_take_succ : ∀ (l : List F) (i : Nat) (z : F) (h : i < l.length),
    horner (l.take (i + 1)) z = horner (l.take i) z + z ^ i * l[i]
  | a :: t, 0, z, _ => by simp [horner, Semiring.pow_zero]; grind
  | a :: t, i + 1, z, h => by
    have ih := horner_take_succ t i z (by simp at h; omega)
    simp only [List.take_succ_cons, horner, List.getElem_cons_succ] at *
    rw [ih, Semiring.pow_succ]; grind

/-! ### `poly10::eval` -/

theorem eval_loop_spec (c : Slice U16) (x acc : U16) (i : Usize) (hi : i.val ≤ c.length) :
    keyshare_core.poly10.eval_loop c x acc i ⦃ v =>
      toGF10 v = horner ((gfList c.val).take i.val) (toGF10 x) + toGF10 x ^ i.val * toGF10 acc ⦄ := by
  unfold keyshare_core.poly10.eval_loop
  if h : i > 0#usize then
    simp only [h, ite_true]
    have h0 : 0 < i.val := by scalar_tac
    step as ⟨i1, hi1⟩
    step as ⟨m, hm⟩
    step as ⟨ci, hci⟩
    step as ⟨r, hr⟩
    step with eval_loop_spec c x r i1 (by simp only [Slice.length] at hi ⊢; omega) as ⟨v, hv⟩
    have hr' : r = m ^^^ ci := by scalar_tac
    have hii : i.val = i1.val + 1 := by omega
    have hlen : i1.val < (gfList c.val).length := by
      rw [gfList, List.length_map]; simp only [Slice.length] at hi; omega
    rw [hv, hii, horner_take_succ _ _ _ hlen, hr', toGF10_xor, hm, hci, Semiring.pow_succ]
    simp only [gfList, List.getElem_map]
    grind
  else
    simp only [h, ite_false]
    have : i.val = 0 := by scalar_tac
    simp only [this, List.take_zero, horner, Semiring.pow_zero]; grind
termination_by i.val
decreasing_by all_goals scalar_tac

/-- **`poly10::eval` is Horner evaluation in GF(2^8).** It never fails, and its
result is `horner` of the coefficients (as field elements) at `x`. -/
@[step]
theorem eval_spec (c : Slice U16) (x : U16) :
    keyshare_core.poly10.eval c x ⦃ v => toGF10 v = horner (gfList c.val) (toGF10 x) ⦄ := by
  unfold keyshare_core.poly10.eval
  step with eval_loop_spec c x 0#u16 (Slice.len c) (by simp) as ⟨v, hv⟩
  rw [hv]
  have : (Slice.len c).val = (gfList c.val).length := by simp [gfList]
  rw [this, List.take_length]
  rw [toGF10_zero]; grind


theorem gfList_getD (l : List U16) (k : Nat) (h : k < l.length) :
    (gfList l).getD k 0 = toGF10 l[k] := by
  simp [gfList, List.getD_eq_getElem?_getD, h]


/-! ### `poly10::dot` -/

/-- `∑_{j ≤ k < n} a[k] * b[k]`. -/
def dotRange (a b : List GF10) (j n : Nat) : GF10 :=
  if j < n then a.getD j 0 * b.getD j 0 + dotRange a b (j + 1) n else 0
termination_by n - j

theorem dotRange_step (a b : List GF10) (j n : Nat) (h : j < n) :
    dotRange a b j n = a.getD j 0 * b.getD j 0 + dotRange a b (j + 1) n := by
  rw [dotRange, if_pos h]

theorem dotRange_end (a b : List GF10) (j n : Nat) (h : ¬ j < n) : dotRange a b j n = 0 := by
  rw [dotRange, if_neg h]

theorem dot_loop_spec (a b : Slice U16) (n : Usize) (acc : U16) (j : Usize)
    (hna : n.val ≤ a.length) (hnb : n.val ≤ b.length) :
    keyshare_core.poly10.dot_loop a b n acc j ⦃ v =>
      toGF10 v = toGF10 acc + dotRange (gfList a.val) (gfList b.val) j.val n.val ⦄ := by
  unfold keyshare_core.poly10.dot_loop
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
    rw [hv, hr', toGF10_xor, hp, hai, hbi]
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

/-- **`poly10::dot`** is `∑_k a[k] * b[k]` over the common length. -/
@[step]
theorem dot_spec (a b : Slice U16) :
    keyshare_core.poly10.dot a b ⦃ v =>
      toGF10 v = dotRange (gfList a.val) (gfList b.val) 0 (min a.length b.length) ⦄ := by
  unfold keyshare_core.poly10.dot
  if h : Slice.len a < Slice.len b then
    simp only [h, ite_true]
    step with dot_loop_spec a b (Slice.len a) 0#u16 0#usize (by simp) (by scalar_tac) as ⟨v, hv⟩
    rw [hv]
    have : min a.length b.length = a.length := by scalar_tac
    rw [this, toGF10_zero]; ext1; simp
  else
    simp only [h, ite_false]
    step with dot_loop_spec a b (Slice.len b) 0#u16 0#usize (by scalar_tac) (by simp) as ⟨v, hv⟩
    rw [hv]
    have : min a.length b.length = b.length := by scalar_tac
    rw [this, toGF10_zero]; ext1; simp

/-! ### `poly10::lagrange_at` -/

/-- `∏_{m ≤ k < n, k ≠ j} g(xs[k])`, multiplied in index order. -/
def prodRange (xs : List GF10) (g : GF10 → GF10) (j m n : Nat) : GF10 :=
  if m < n then (if m ≠ j then g (xs.getD m 0) else 1) * prodRange xs g j (m + 1) n else 1
termination_by n - m

theorem prodRange_step (xs : List GF10) (g : GF10 → GF10) (j m n : Nat) (h : m < n) :
    prodRange xs g j m n = (if m ≠ j then g (xs.getD m 0) else 1) * prodRange xs g j (m + 1) n := by
  rw [prodRange, if_pos h]

theorem prodRange_end (xs : List GF10) (g : GF10 → GF10) (j m n : Nat) (h : ¬ m < n) :
    prodRange xs g j m n = 1 := by
  rw [prodRange, if_neg h]

theorem lagrange_inner_spec (xs : Slice U16) (x : U16) (n j : Usize) (num den : U16) (m : Usize)
    (hn : n.val ≤ xs.length) (hj : j.val < n.val) :
    keyshare_core.poly10.lagrange_at_loop0_loop0 xs x n j num den m ⦃ p =>
      toGF10 p.1 = toGF10 num * prodRange (gfList xs.val) (fun y => toGF10 x + y) j.val m.val n.val ∧
      toGF10 p.2 = toGF10 den * prodRange (gfList xs.val)
        (fun y => (gfList xs.val).getD j.val 0 + y) j.val m.val n.val ⦄ := by
  unfold keyshare_core.poly10.lagrange_at_loop0_loop0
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
      rw [hq1, hq2, hm1', hnum2, hden2, hd1', hd2', toGF10_xor, toGF10_xor, hxm, hxj,
        gfList_getD _ _ (by omega), gfList_getD _ _ (by omega)]
      constructor <;> grind
  else
    simp only [h, ite_false]
    have hm : ¬ m.val < n.val := by scalar_tac
    rw [prodRange_end _ _ _ _ _ hm, prodRange_end _ _ _ _ _ hm]; first | (simp; constructor <;> grind) | simp | grind
termination_by n.val - m.val
decreasing_by all_goals scalar_tac

/-- The Lagrange basis value for point `k` at `x`, as `lagrange_at` computes it:
`∏_{m ≠ k} (x - xs[m]) · (∏_{m ≠ k} (xs[k] - xs[m]))⁻¹`. -/
def basis (xs : List GF10) (x : GF10) (n k : Nat) : GF10 :=
  prodRange xs (fun y => x + y) k 0 n * (prodRange xs (fun y => xs.getD k 0 + y) k 0 n)⁻¹

theorem lagrange_outer_spec (xs : Slice U16) (x : U16) (n : Usize) (l : alloc.vec.Vec U16)
    (j : Usize) (hn : n.val ≤ xs.length) (hl : l.length = n.val) (hj : j.val ≤ n.val) :
    keyshare_core.poly10.lagrange_at_loop0 xs x n l j ⦃ l' =>
      l'.length = n.val ∧ ∀ k < n.val, toGF10 (l'.val.getD k 0#u16) =
        if k < j.val then toGF10 (l.val.getD k 0#u16) else basis (gfList xs.val) (toGF10 x) n.val k ⦄ := by
  unfold keyshare_core.poly10.lagrange_at_loop0
  if h : j < n then
    simp only [h, ite_true]
    have hjn : j.val < n.val := by scalar_tac
    step with lagrange_inner_spec xs x n j 1#u16 1#u16 0#usize hn hjn as ⟨num, den, hnum, hden⟩
    step as ⟨iv, hiv⟩
    step as ⟨b, hb⟩
    step as ⟨old, back, hold, hback⟩
    subst hback
    step as ⟨j1, hj1⟩
    have hlen' : (l.set j b).length = n.val := by simp [hl]
    step with lagrange_outer_spec xs x n (l.set j b) j1 hn hlen' (by omega) as ⟨l', hl'1, hl'2⟩
    refine ⟨hl'1, fun k hk => ?_⟩
    rw [hl'2 k hk, hj1]
    have hnum' : toGF10 num = prodRange (gfList xs.val) (fun y => toGF10 x + y) j.val 0 n.val := by
      rw [hnum, toGF10_one, Semiring.one_mul]
    have hden' : toGF10 den = prodRange (gfList xs.val) (fun y => (gfList xs.val).getD j.val 0 + y)
        j.val 0 n.val := by rw [hden, toGF10_one, Semiring.one_mul]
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

/-- **`poly10::lagrange_at`** returns the Lagrange basis values at `x`. -/
@[step]
theorem lagrange_at_spec (xs : Slice U16) (x : U16) :
    keyshare_core.poly10.lagrange_at xs x ⦃ l =>
      l.length = xs.length ∧ ∀ k < xs.length,
        toGF10 (l.val.getD k 0#u16) = basis (gfList xs.val) (toGF10 x) xs.length k ⦄ := by
  unfold keyshare_core.poly10.lagrange_at
  step as ⟨l, hl⟩
  step with lagrange_outer_spec xs x (Slice.len xs) l 0#usize (by simp) (by simp [hl]) (by simp)
    as ⟨l', hl'1, hl'2⟩
  refine ⟨by simpa using hl'1, fun k hk => ?_⟩
  have := hl'2 k (by simpa using hk)
  simpa using this

theorem dotRange_congr (a b b' : List GF10) (j n : Nat)
    (h : ∀ k, j ≤ k → k < n → b.getD k 0 = b'.getD k 0) :
    dotRange a b j n = dotRange a b' j n := by
  induction h' : n - j generalizing j with
  | zero => rw [dotRange_end _ _ _ _ (by omega), dotRange_end _ _ _ _ (by omega)]
  | succ d ih =>
    rw [dotRange_step a b j n (by omega), dotRange_step a b' j n (by omega),
      h j (by omega) (by omega), ih (j + 1) (fun k hk1 hk2 => h k (by omega) hk2) (by omega)]

/-- **`poly10::interpolate_at`** returns `∑_k ys[k] · basis_k(x)`, over the
points it has values for. -/
@[step]
theorem interpolate_at_spec (xs ys : Slice U16) (x : U16) :
    keyshare_core.poly10.interpolate_at xs ys x ⦃ v =>
      toGF10 v = dotRange (gfList ys.val) ((List.range xs.length).map
        (basis (gfList xs.val) (toGF10 x) xs.length)) 0 (min ys.length xs.length) ⦄ := by
  unfold keyshare_core.poly10.interpolate_at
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


theorem sub_eq_add' (a b : GF10) : a - b = a + b := rfl

theorem one_mul' (a : GF10) : 1 * a = a := Semiring.one_mul a

/-! ### Products over indices are `prodSub` over the list with one entry removed -/

theorem prodRange_eq (X : List GF10) (c : GF10) (k n : Nat) : ∀ m, m ≤ n →
    prodRange X (fun y => c + y) k m n =
      prodSub (((List.range' m (n - m)).filter (fun i => i ≠ k)).map (fun i => X.getD i 0)) c := by
  intro m hm
  induction h : n - m generalizing m with
  | zero =>
    rw [prodRange_end _ _ _ _ _ (by omega)]
    simp [show n - m = 0 by omega, prodSub]
  | succ d ih =>
    rw [prodRange_step _ _ _ _ _ (by omega), ih (m + 1) (by omega) (by omega)]
    rw [List.range'_succ]
    by_cases hk : m = k
    · subst hk; simp [one_mul']
    · simp [hk, prodSub, sub_eq_add']

theorem map_getD_range (X : List GF10) :
    (List.range X.length).map (fun i => X.getD i 0) = X := by
  apply List.ext_getElem
  · simp
  · intro i h1 h2; simp [List.getElem?_eq_getElem h2]

theorem filter_range_eraseIdx : ∀ (X : List GF10) (k : Nat),
    ((List.range X.length).filter (fun i => i ≠ k)).map (fun i => X.getD i 0) = X.eraseIdx k
  | [], _ => by simp
  | a :: X, 0 => by
    rw [List.length_cons, List.range_succ_eq_map]
    simp [List.filter_map, Function.comp_def]
    exact map_getD_range X
  | a :: X, k + 1 => by
    rw [List.length_cons, List.range_succ_eq_map]
    simp only [List.filter_cons, List.filter_map, Function.comp_def]
    simp [List.eraseIdx_cons_succ]
    have := filter_range_eraseIdx X k
    simpa [Function.comp_def] using this

theorem prodRange_full (X : List GF10) (c : GF10) (k : Nat) :
    prodRange X (fun y => c + y) k 0 X.length = prodSub (X.eraseIdx k) c := by
  rw [prodRange_eq X c k X.length 0 (Nat.zero_le _), Nat.sub_zero, ← List.range_eq_range',
    filter_range_eraseIdx]

/-! ### V2's Lagrange sum, in index form -/

theorem dotRange_shift (a b : GF10) (A B : List GF10) (j n : Nat) :
    dotRange (a :: A) (b :: B) (j + 1) (n + 1) = dotRange A B j n := by
  induction h : n - j generalizing j with
  | zero => rw [dotRange_end _ _ _ _ (by omega), dotRange_end _ _ _ _ (by omega)]
  | succ d ih =>
    rw [dotRange_step (a :: A) (b :: B) (j + 1) (n + 1) (by omega),
      dotRange_step A B j n (by omega), ih (j + 1) (by omega)]
    simp

/-- The Lagrange term for point `k`, with the other points `others`. -/
def lterm (others : List GF10) (xk z : GF10) : GF10 := prodSub others z * (prodSub others xk)⁻¹

theorem terms_eq : ∀ (X Y pre : List GF10) (z : GF10), X.length = Y.length →
    terms pre (X.zip Y) z = dotRange Y ((List.range X.length).map (fun k =>
      lterm ((pre ++ X).eraseIdx (pre.length + k)) (X.getD k 0) z)) 0 X.length
  | [], [], pre, z, _ => by simp [terms, dotRange_end]
  | x :: X, y :: Y, pre, z, h => by
    have hl : X.length = Y.length := by simpa using h
    rw [List.zip_cons_cons, terms, List.map_fst_zip (by omega), List.length_cons,
      List.range_succ_eq_map, List.map_cons, dotRange_step _ _ 0 _ (by omega), List.map_map,
      dotRange_shift, terms_eq X Y (pre ++ [x]) z hl]
    have e0 : (pre ++ x :: X).eraseIdx (pre.length + 0) = pre ++ X := by
      rw [List.eraseIdx_append_of_length_le (by omega)]; simp
    have ek : ∀ k, (pre ++ x :: X).eraseIdx (pre.length + (k + 1)) =
        (pre ++ [x] ++ X).eraseIdx ((pre ++ [x]).length + k) := by
      intro k; simp [List.append_assoc, Nat.add_comm, Nat.add_left_comm]
    simp only [Function.comp_def, Nat.succ_eq_add_one, ek, e0, lterm, List.getD_cons_succ,
      List.getD_cons_zero, List.getD_cons_zero]
    grind

theorem gfList_length (l : List U16) : (gfList l).length = l.length := by simp [gfList]

/-- **The code's Lagrange sum interpolates.** For distinct points `X`, values
`Y` of a polynomial `f` with at most `X.length` coefficients, the index-form
sum that the code computes equals `f(z)`. -/
theorem lagrange_sum_correct (X Y f : List GF10) (z : GF10) (hlen : X.length = Y.length)
    (hnd : X.Nodup) (hf : f.length ≤ X.length)
    (hpts : ∀ k < X.length, horner f (X.getD k 0) = Y.getD k 0) :
    dotRange Y ((List.range X.length).map (basis X z X.length)) 0 X.length = horner f z := by
  have hb : (List.range X.length).map (basis X z X.length) =
      (List.range X.length).map (fun k =>
        lterm (([] ++ X).eraseIdx (([] : List GF10).length + k)) (X.getD k 0) z) := by
    apply List.map_congr_left; intro k _
    simp only [basis, lterm, List.nil_append, List.length_nil, Nat.zero_add]
    rw [prodRange_full, prodRange_full]
  rw [hb, ← terms_eq X Y [] z hlen]
  show lagrange (X.zip Y) z = horner f z
  apply lagrange_correct (X.zip Y) f
  · rw [List.map_fst_zip (by omega)]; exact hnd
  · simp [List.length_zip]; omega
  · intro p hp
    obtain ⟨k, hk, rfl⟩ := List.mem_iff_getElem.mp hp
    simp only [List.getElem_zip]
    have hk' : k < X.length := by simp [List.length_zip] at hk; omega
    have := hpts k hk'
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some,
      List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some] at this
    exact this

/-- **`poly10::interpolate_at` interpolates correctly.** If the points `xs` are
distinct and `ys` are the values at them of a polynomial `f` with at most
`xs.length` coefficients, the extracted code returns `f(x)` (and never fails). -/
theorem interpolate_correct (xs ys : Slice U16) (x : U16) (f : List GF10)
    (hlen : xs.length = ys.length) (hnd : (gfList xs.val).Nodup) (hf : f.length ≤ xs.length)
    (hpts : ∀ k < xs.length,
      horner f ((gfList xs.val).getD k 0) = (gfList ys.val).getD k 0) :
    keyshare_core.poly10.interpolate_at xs ys x ⦃ v => toGF10 v = horner f (toGF10 x) ⦄ := by
  step with interpolate_at_spec xs ys x as ⟨v, hv⟩
  have hX : (gfList xs.val).length = xs.length := gfList_length _
  have hmin : min ys.length xs.length = xs.length := by omega
  rw [hv, hmin, ← hX]
  exact lagrange_sum_correct _ _ f _ (by simp [gfList_length]; omega) hnd (by omega)
    (by rw [hX]; exact hpts)

/-- The points as (x, y) pairs of field elements. -/
def pts (xs ys : Slice U16) : List (GF10 × GF10) := (gfList xs.val).zip (gfList ys.val)

theorem disagreements_loop_spec (f xs ys : Slice U16) (wrong j : Usize)
    (hy : xs.length ≤ ys.length) (hj : j.val ≤ xs.length) (hw : wrong.val ≤ j.val) :
    keyshare_core.poly10.disagreements_loop f xs ys wrong j ⦃ w =>
      wrong.val + KeyshareV2.disagreements (gfList f.val) ((pts xs ys).drop j.val) ≤ w.val ⦄ := by
  unfold keyshare_core.poly10.disagreements_loop
  have hxmax : xs.length ≤ Usize.max := by simp [Slice.length]
  if h : j < Slice.len xs then
    simp only [h, ite_true]
    have hjx : j.val < xs.length := by scalar_tac
    have hpl : j.val < (pts xs ys).length := by
      simp [pts, gfList_length, List.length_zip]; simp [Slice.length] at hjx hy; omega
    step as ⟨xj, hxj⟩
    step as ⟨e, he⟩
    step as ⟨yj, hyj⟩
    have hdrop : (pts xs ys).drop j.val = ((pts xs ys)[j.val]) :: (pts xs ys).drop (j.val + 1) :=
      List.drop_eq_getElem_cons hpl
    have hpj : (pts xs ys)[j.val] = (toGF10 xj, toGF10 yj) := by
      simp [pts, gfList, hxj, hyj]
    if hne : e != yj then
      simp only [hne, ite_true]
      step as ⟨w1, hw1⟩
      step as ⟨j1, hj1⟩
      step with disagreements_loop_spec f xs ys w1 j1 hy (by omega) (by omega) as ⟨w, hw'⟩
      rw [hj1] at hw'
      rw [hdrop, hpj]
      simp only [KeyshareV2.disagreements, List.filter_cons] at ⊢
      try simp only [KeyshareV2.disagreements] at hw'
      split <;> (try simp only [List.length_cons] at hw' ⊢) <;> scalar_tac
    else
      simp only [hne, Bool.false_eq_true, ite_false, bind_tc_ok]
      step as ⟨j1, hj1⟩
      step with disagreements_loop_spec f xs ys wrong j1 hy (by omega) (by omega) as ⟨w, hw'⟩
      rw [hj1] at hw'
      rw [hdrop, hpj]
      simp only [KeyshareV2.disagreements, List.filter_cons] at ⊢
      try simp only [KeyshareV2.disagreements] at hw'
      have : (horner (gfList f.val) (toGF10 xj) != toGF10 yj) = false := by
        rw [← he]; simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hne ⊢; simp [hne]
      simp only [this, Bool.false_eq_true, ite_false]; exact hw'
  else
    simp only [h, ite_false, WP.spec_ok]
    have hjx : xs.length ≤ j.val := by scalar_tac
    have : (pts xs ys).drop j.val = [] := by
      apply List.drop_eq_nil_of_le; simp [pts, gfList_length, List.length_zip]
      simp [Slice.length] at hjx; omega
    simp [this, KeyshareV2.disagreements]
termination_by xs.length - j.val
decreasing_by all_goals scalar_tac

/-- **`poly10::disagreements`** counts at least the points where `f` disagrees
with the values as field elements (V2's `disagreements`). It may count more: a
symbol of 1024 or more differs from its low 10 bits. -/
@[step]
theorem disagreements_spec (f xs ys : Slice U16) (hy : xs.length ≤ ys.length) :
    keyshare_core.poly10.disagreements f xs ys ⦃ w =>
      KeyshareV2.disagreements (gfList f.val) (pts xs ys) ≤ w.val ⦄ := by
  unfold keyshare_core.poly10.disagreements
  step with disagreements_loop_spec f xs ys 0#usize 0#usize hy (by simp) (by simp) as ⟨w, hw⟩
  simpa using hw

/-! ### Soundness of `berlekamp_welch` -/

theorem bind_eq_ok {α β} {x : Result α} {g : α → Result β} {v : β}
    (h : (x >>= g) = Result.ok v) : ∃ a, x = Result.ok a ∧ g a = Result.ok v := by
  cases hm : x.match with
  | ok a =>
    have hx : x = Result.ok a := Result.match.isOk.mp hm
    subst hx
    exact ⟨a, rfl, by simpa [bind_tc_eq] using h⟩
  | vis e k =>
    have hx : x = Result.vis e k := Result.match.isVis.mp hm
    subst hx
    rw [bind_tc_eq, bind_vis] at h
    have := congrArg Result.match h
    simp at this
  | div =>
    have hx : x = Result.div := Result.match.isDiv.mp hm
    subst hx
    rw [bind_tc_eq, bind_div] at h
    have := congrArg Result.match h
    simp at this

theorem ok_of_spec {α} {x : Result α} {p : α → Prop} {a : α} (hs : WP.spec x p) (h : x = Result.ok a) :
    p a := by
  subst h; exact (WP.spec_ok a).mp hs

theorem bw_sound (xs ys : Slice U16) (k : Usize) (f : alloc.vec.Vec U16)
    (H : keyshare_core.poly10.berlekamp_welch xs ys k = Result.ok (some f)) :
    (gfList f.val).length ≤ k.val ∧
      KeyshareV2.disagreements (gfList f.val) (pts xs ys) ≤ (xs.length - k.val) / 2 := by
  unfold keyshare_core.poly10.berlekamp_welch at H
  dsimp only at H
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  rename_i hk0 hnk hyn
  obtain ⟨i1, hi1, H⟩ := bind_eq_ok H
  obtain ⟨e, he, H⟩ := bind_eq_ok H
  have hi1v : i1.val = xs.length - k.val := by
    have := ok_of_spec (UScalar.sub_spec (x := Slice.len xs) (y := k) (by scalar_tac)) hi1
    simpa using this.1
  have hev : e.val = (xs.length - k.val) / 2 := by
    obtain ⟨z, hz, hzv⟩ := UScalar.div_spec i1 (y := 2#usize) (by simp)
    rw [hz] at he; cases Result.ok_injective he; simpa [hi1v] using hzv
  -- Skip ahead over everything up to the final checks.
  repeat (obtain ⟨_, _, H⟩ := bind_eq_ok H)
  rename_i sol hsol
  obtain ⟨o, s1, s2⟩ := sol
  cases o with
  | none => exact absurd (Result.ok_injective H) (by simp)
  | some v =>
  try simp only at H
  repeat (obtain ⟨_, _, H⟩ := bind_eq_ok H)
  rename_i o1 ho1
  cases o1 with
  | none => exact absurd (Result.ok_injective H) (by simp)
  | some v1 =>
  obtain ⟨g, hg, H⟩ := bind_eq_ok H
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  rename_i hlen
  obtain ⟨i5, hi5, H⟩ := bind_eq_ok H
  split at H
  · exact absurd (Result.ok_injective H) (by simp)
  rename_i hdis
  have hgf : g = f := by simpa using Result.ok_injective H
  subst hgf
  have hyx : xs.length ≤ ys.length := by
    have : ys.val.length = xs.val.length := by simpa using hyn
    simp only [Slice.length]; omega
  have hi5v := ok_of_spec (disagreements_spec (alloc.vec.Vec.deref g) xs ys hyx) hi5
  rw [deref_val] at hi5v
  refine ⟨?_, ?_⟩
  · rw [gfList_length]; simp at hlen; scalar_tac
  · have : i5.val ≤ e.val := by scalar_tac
    omega

/-- **`poly10::berlekamp_welch` returns the right polynomial.** Let the points
`xs` be distinct and `ys` the same length, and let `c` (at most `k`
coefficients) be the original polynomial, wrong at no more than (n - k) / 2 of
the values. If the extracted `berlekamp_welch` returns `some f`, then `f` is
`c`: they agree everywhere. -/
theorem berlekamp_welch_correct (xs ys : Slice U16) (k : Usize) (f : alloc.vec.Vec U16)
    (c : List GF10) (hnd : (gfList xs.val).Nodup) (hlen : ys.length = xs.length)
    (hk : k.val ≤ xs.length) (hc : c.length ≤ k.val)
    (herr : KeyshareV2.disagreements c (pts xs ys) ≤ (xs.length - k.val) / 2)
    (H : keyshare_core.poly10.berlekamp_welch xs ys k = Result.ok (some f)) :
    ∀ z, horner (gfList f.val) z = horner c z := by
  obtain ⟨hf, hdf⟩ := bw_sound xs ys k f H
  have hpl : (pts xs ys).length = xs.length := by
    simp [pts, gfList_length, List.length_zip]; simp [Slice.length] at hlen; omega
  have hfst : (pts xs ys).map Prod.fst = gfList xs.val :=
    List.map_fst_zip (by simp [gfList_length]; simp [Slice.length] at hlen; omega)
  rw [← hpl] at hdf herr hk
  exact KeyshareV2.berlekamp_welch_output_correct (pts xs ys) c (gfList f.val) k.val
    (by rw [hfst]; exact hnd) hc hf hk herr hdf

end KeyshareCode.P10
