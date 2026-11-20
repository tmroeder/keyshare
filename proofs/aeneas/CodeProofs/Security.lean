/-
  Perfect secrecy of the extracted Shamir code.

  The math (V1/V2) proves that byte-wise Shamir sharing is perfectly secret;
  `share_at_spec` proves that the extracted `share_at` computes it. This file
  joins the two: a coalition of at most m parties, viewing the outputs of the
  extracted `share_at` itself, gets the same distribution of views whatever
  the secret is, when the coefficient bytes are uniformly random. That is the
  counting form of Lemma 3 of the paper (bijections give equal distributions),
  proved here with Mathlib's finite sets.
-/
import Mathlib
import CodeProofs

open Aeneas Aeneas.Std Keyshare

namespace KeyshareCode

/-! ### Transporting perfect secrecy -/

/-- Perfect secrecy survives relabeling the secret (any map `α`), re-encoding
the randomness by a bijection `β`, and post-processing the view (any `g`). -/
theorem PerfectlySecret.transport {S R V S' R' V' : Type} {view : S → R → V}
    (h : PerfectlySecret view) (α : S' → S) (β : R' ≃ R) (g : V → V') :
    PerfectlySecret (fun s r => g (view (α s) (β r))) := by
  intro s s'
  obtain ⟨σ, τ, h1, h2, h3⟩ := h (α s) (α s')
  refine ⟨fun r => β.symm (σ (β r)), fun r => β.symm (τ (β r)), ?_, ?_, ?_⟩
  · intro r; simp [h1]
  · intro r; simp [h2]
  · intro r; simp [h3]

/-- Post-processing by an injective map can be undone: if `g ∘ view` is
perfectly secret and `g` is injective, so is `view`. -/
theorem PerfectlySecret.of_injective {S R V V' : Type} {view : S → R → V} {g : V → V'}
    (hg : Function.Injective g) (h : PerfectlySecret (fun s r => g (view s r))) :
    PerfectlySecret view := by
  intro s s'
  obtain ⟨σ, τ, h1, h2, h3⟩ := h s s'
  exact ⟨σ, τ, h1, h2, fun r => hg (h3 r)⟩

/-- **Lemma 3, counting form.** For a perfectly secret scheme with finite
randomness, every view arises from exactly as many random choices under any
secret. With uniform randomness, the view therefore has the same distribution
whatever the secret is. -/
theorem PerfectlySecret.card_eq {S R V : Type} [Fintype R] [DecidableEq V] {view : S → R → V}
    (h : PerfectlySecret view) (s s' : S) (v : V) :
    (Finset.univ.filter (fun r => view s r = v)).card =
      (Finset.univ.filter (fun r => view s' r = v)).card := by
  obtain ⟨σ, τ, h1, h2, h3⟩ := h s s'
  apply Finset.card_nbij' σ τ
  · intro r hr; simp only [Finset.coe_filter, Finset.mem_univ, true_and, Set.mem_setOf_eq] at hr ⊢
    rw [← h3]; exact hr
  · intro r hr; simp only [Finset.coe_filter, Finset.mem_univ, true_and, Set.mem_setOf_eq] at hr ⊢
    rw [h3, h2]; exact hr
  · intro r _; exact h1 r
  · intro r _; exact h2 r

/-- The probability of view `v` for secret `s`, with uniform randomness. -/
noncomputable def viewProb {S R V : Type} [Fintype R] [DecidableEq V] (view : S → R → V)
    (s : S) (v : V) : ℚ :=
  (Finset.univ.filter (fun r => view s r = v)).card / Fintype.card R

theorem PerfectlySecret.prob_eq {S R V : Type} [Fintype R] [DecidableEq V] {view : S → R → V}
    (h : PerfectlySecret view) (s s' : S) (v : V) : viewProb view s v = viewProb view s' v := by
  simp only [viewProb, PerfectlySecret.card_eq h s s' v]

/-! ### Bytes and field elements -/

instance : Fintype U8 :=
  Fintype.ofEquiv (BitVec 8) ⟨fun b => ⟨b⟩, fun u => u.bv, fun _ => rfl, fun _ => rfl⟩

/-- The byte for a field element (inverse of `toGF`). -/
def fromGF (g : GF8) : U8 := toU8 g.val

@[simp] theorem fromGF_toGF (a : U8) : fromGF (toGF a) = a := rfl
@[simp] theorem toGF_fromGF (g : GF8) : toGF (fromGF g) = g := rfl

theorem toGF_injective : Function.Injective toGF := fun _ _ h => toGF_inj h

theorem toGF_ne_zero {x : U8} (h : x ≠ 0#u8) : toGF x ≠ 0 := by
  intro h'; apply h; apply toGF_inj; rw [h', toGF_zero]

/-! ### Results that a spec says succeed -/

theorem spec_ok {α} {m : Result α} {p : α → Prop} (h : WP.spec m p) :
    ∃ v, m = Result.ok v ∧ p v := by
  cases hm : m.match with
  | ok a =>
    have := Result.match.isOk.mp hm; subst this
    exact ⟨a, rfl, (WP.spec_ok a).mp h⟩
  | vis e k =>
    have := Result.match.isVis.mp hm; subst this
    exact absurd h (by simp [WP.spec_vis])
  | div =>
    have := Result.match.isDiv.mp hm; subst this
    exact absurd h (by simp [WP.spec_div])

/-- The value of a computation that returns a vector (empty if it fails). -/
def outVal (r : Result (alloc.vec.Vec U8)) : List U8 :=
  match r.match with
  | .ok v => v.val
  | _ => []

theorem outVal_ok (v : alloc.vec.Vec U8) : outVal (Result.ok v) = v.val := by
  simp [outVal]

/-! ### Flat coefficient bytes and per-byte coefficient rows -/

theorem rows_flatten (m : Nat) : ∀ (rs : List (List GF8)), (∀ r ∈ rs, r.length = m) →
    ∀ i (hi : i < rs.length), coeffRow rs.flatten m i = rs[i]
  | [], _, i, hi => by simp at hi
  | r :: rs, hr, 0, _ => by
    have : r.length = m := hr r (by simp)
    simp [coeffRow, ← this]
  | r :: rs, hr, i + 1, hi => by
    have hrm : r.length = m := hr r (by simp)
    have ih := rows_flatten m rs (fun x hx => hr x (by simp [hx])) i (by simpa using hi)
    simp only [coeffRow, List.flatten_cons] at ih ⊢
    rw [show (i + 1) * m = r.length + i * m by rw [hrm, Nat.add_mul, Nat.one_mul, Nat.add_comm],
      ← List.drop_drop, List.drop_left]
    simpa using ih

theorem flatten_rows (m : Nat) : ∀ (L : Nat) (c : List GF8), c.length = L * m →
    (List.ofFn (fun i : Fin L => coeffRow c m i)).flatten = c
  | 0, c, h => by simp at h; subst h; simp
  | L + 1, c, h => by
    rw [List.ofFn_succ, List.flatten_cons]
    have hrest : ∀ i : Fin L, coeffRow c m (i.val + 1) = coeffRow (c.drop m) m i := by
      intro i; simp only [coeffRow, List.drop_drop]
      congr 2; rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
    simp only [Fin.val_succ, Fin.val_zero, hrest]
    rw [flatten_rows m L (c.drop m) (by simp [h, Nat.add_mul])]
    simp [coeffRow]

/-- The flat coefficient bytes the code takes, re-encoded as one row of `m`
field elements per secret byte: a bijection. -/
def rowsEquiv (L m : Nat) : List.Vector U8 (L * m) ≃ (Fin L → Coeffs GF8 m) where
  toFun c i := ⟨coeffRow (gfList c.toList) m i, by
    apply coeffRow_length; simp [gfList_length]
    exact Nat.mul_le_mul_right _ i.isLt⟩
  invFun r := ⟨((List.ofFn (fun i => (r i).1)).flatten).map fromGF, by
    have : ∀ x, (r x).1.length = m := fun x => (r x).2
    simp [List.length_flatten, List.sum_ofFn, this]⟩
  left_inv c := by
    apply List.Vector.eq
    simp only [List.Vector.toList_mk]
    rw [flatten_rows m L _ (by simp [gfList_length])]
    simp [gfList, Function.comp_def]
  right_inv r := by
    funext i; apply Subtype.ext
    simp only [List.Vector.toList_mk]
    have : gfList (((List.ofFn (fun i => (r i).1)).flatten).map fromGF) =
        (List.ofFn (fun i => (r i).1)).flatten := by
      simp [gfList, Function.comp_def]
    rw [this, rows_flatten m _ (by intro x hx; obtain ⟨j, rfl⟩ := List.mem_ofFn.mp hx; exact (r j).2)
      i (by simp)]
    simp

@[simp] theorem rowsEquiv_apply (L m : Nat) (c : List.Vector U8 (L * m)) (i : Fin L) :
    ((rowsEquiv L m c) i).1 = coeffRow (gfList c.toList) m i := rfl

/-! ### The view of a coalition running the extracted `share_at` -/

/-- The secret as the byte slice the code takes. -/
def secretSlice {L : Nat} (s : List.Vector U8 L) (hL : L ≤ Usize.max) : Slice U8 :=
  Slice.from s.toList (by simpa using hL)

/-- The flat coefficient bytes as the slice the code takes. -/
def coeffSlice {n : Nat} (c : List.Vector U8 n) (h : n ≤ Usize.max) : Slice U8 :=
  Slice.from c.toList (by simpa using h)

/-- What a coalition holding the shares at the points `xs` sees: for each of
its points, the bytes the extracted `share_at` returns. -/
def codeView (L : Nat) (m : Usize) (xs : List U8) (hL : L ≤ Usize.max)
    (hLm : L * m.val ≤ Usize.max) (s : List.Vector U8 L) (c : List.Vector U8 (L * m.val)) :
    List (List U8) :=
  xs.map (fun x => outVal (keyshare_core.shamir.share_at (secretSlice s hL) (coeffSlice c hLm) m x))

/-- Reads the per-byte views of the math (one list over the points for each
secret byte) as one byte list per point, as the code returns them. -/
def transposeView (L n : Nat) (w : Fin L → List GF8) : List (List U8) :=
  (List.range n).map (fun j => (List.ofFn (fun i : Fin L => (w i).getD j 0)).map fromGF)

theorem gfList_getD_vec {L : Nat} (s : List.Vector U8 L) (i : Fin L) :
    (gfList s.toList).getD i 0 = toGF (s.get i) := by
  rw [gfList_getD _ _ (by simp)]; simp [List.Vector.get_eq_get_toList]

theorem codeView_eq (L : Nat) (m : Usize) (xs : List U8) (hL : L ≤ Usize.max)
    (hLm : L * m.val ≤ Usize.max) (s : List.Vector U8 L) (c : List.Vector U8 (L * m.val)) :
    codeView L m xs hL hLm s c =
      transposeView L xs.length (fun i => view (xs.map toGF) (toGF (s.get i))
        ((rowsEquiv L m.val c) i).1) := by
  apply List.ext_getElem
  · simp [codeView, transposeView]
  intro j h1 h2
  have hj : j < xs.length := by simpa [codeView] using h1
  simp only [codeView, transposeView, List.getElem_map, List.getElem_range]
  obtain ⟨out, hout, hlen, hval⟩ := spec_ok (share_at_spec (secretSlice s hL) (coeffSlice c hLm) m
    xs[j] (by simp [secretSlice, coeffSlice, Slice.length]))
  rw [hout, outVal_ok]
  have hol : out.val.length = L := by simpa [secretSlice, Slice.length] using hlen
  apply List.ext_getElem
  · simp [hol]
  intro i hi1 _
  have hiL : i < L := by omega
  have hv := hval i (by simpa [secretSlice, Slice.length] using hiL)
  simp only [secretSlice, coeffSlice, Slice.from_val] at hv
  simp only [List.getElem_map, List.getElem_ofFn, view, rowsEquiv_apply]
  rw [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_map,
    List.getElem?_eq_getElem hj, Option.map_some, Option.map_some, Option.getD_some]
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi1, Option.getD_some] at hv
  rw [← gfList_getD_vec s ⟨i, hiL⟩]
  simp only [Fin.val_mk]
  rw [← hv, fromGF_toGF]

/-- **The extracted `share_at` is perfectly secret.** Fix a secret length
`L` and `m` coefficients per byte, and a coalition holding the shares at
non-zero points `xs`, at most `m` of them. The randomness is the flat array of
`L·m` coefficient bytes that `share_at` takes. Then the coalition's view of
the extracted code's outputs is perfectly secret. -/
theorem share_at_perfect (L : Nat) (m : Usize) (xs : List U8) (hL : L ≤ Usize.max)
    (hLm : L * m.val ≤ Usize.max) (hx : ∀ x ∈ xs, x ≠ 0#u8) (hm : xs.length ≤ m.val) :
    PerfectlySecret (codeView L m xs hL hLm) := by
  have base := bytewise_shamir_perfect (F := GF8) L m.val (xs.map toGF)
    (by intro x hx'; obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx'; exact toGF_ne_zero (hx y hy))
    (by simpa using hm)
  have T := PerfectlySecret.transport base (fun (s : List.Vector U8 L) i => toGF (s.get i))
    (rowsEquiv L m.val) (transposeView L xs.length)
  have e : codeView L m xs hL hLm = fun s c => transposeView L xs.length
      ((fun s c i => view (xs.map toGF) (s i) (c i).1) (fun i => toGF (s.get i))
        (rowsEquiv L m.val c)) := by
    funext s c; exact codeView_eq L m xs hL hLm s c
  rw [e]; exact T

/-- **The view has the same distribution for every secret.** With the
coefficient bytes drawn uniformly at random, the probability that the
coalition sees any particular view is the same whatever the secret is: the
shares tell the coalition nothing about it. -/
theorem share_at_same_distribution (L : Nat) (m : Usize) (xs : List U8) (hL : L ≤ Usize.max)
    (hLm : L * m.val ≤ Usize.max) (hx : ∀ x ∈ xs, x ≠ 0#u8) (hm : xs.length ≤ m.val)
    (s s' : List.Vector U8 L) (v : List (List U8)) :
    viewProb (codeView L m xs hL hLm) s v = viewProb (codeView L m xs hL hLm) s' v :=
  PerfectlySecret.prob_eq (share_at_perfect L m xs hL hLm hx hm) s s' v

/-! ## XOR sharing -/

/-- The flat random bytes (share `j`, byte `b` at `j·L + b`) re-encoded as, for
each secret byte `b`, the list of its `count` random values: a bijection. -/
def colEquiv (L count : Nat) : List.Vector U8 (count * L) ≃ (Fin L → KeyshareV2.XorRand GF8 count) where
  toFun r b := ⟨(List.range count).map (fun j => toGF (r.toList.getD (j * L + b) 0#u8)), by simp⟩
  invFun w := ⟨List.ofFn (fun q : Fin (count * L) =>
      fromGF ((w ⟨q.val % L, Nat.mod_lt _ (Nat.pos_of_ne_zero (fun h => by
        have h1 := q.isLt; have h2 : count * L = 0 := by simp [h]
        omega))⟩).1.getD (q.val / L) 0)), by simp⟩
  left_inv r := by
    apply List.Vector.eq
    apply List.ext_getElem
    · simp
    intro q h1 h2
    have hq : q < count * L := by simpa using h1
    have hL : 0 < L := Nat.pos_of_ne_zero (fun h => by rw [h, Nat.mul_zero] at hq; omega)
    have hdiv : q / L < count := (Nat.div_lt_iff_lt_mul hL).mpr hq
    simp only [List.Vector.toList_mk, List.getElem_ofFn]
    rw [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hdiv, Option.map_some,
      Option.getD_some, Nat.div_add_mod' q L]
    simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2]
  right_inv w := by
    funext b; apply Subtype.ext
    apply List.ext_getElem
    · simp [(w b).2]
    intro j h1 h2
    have hj : j < count := by simpa using h1
    have hq : j * L + b < count * L := by
      have := b.isLt
      calc j * L + b < j * L + L := by omega
        _ = (j + 1) * L := by rw [Nat.add_mul, Nat.one_mul]
        _ ≤ count * L := Nat.mul_le_mul_right _ hj
    simp only [List.getElem_map, List.getElem_range, List.Vector.toList_mk]
    rw [List.getD_eq_getElem?_getD, List.getElem?_ofFn, dif_pos hq, Option.getD_some]
    simp only [toGF_fromGF, Fin.val_mk]
    have hmod : (j * L + b) % L = b := by
      rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt b.isLt]
    have hdiv : (j * L + b) / L = j := by
      rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by have := b.isLt; omega),
        Nat.div_eq_of_lt b.isLt, Nat.zero_add]
    simp only [hmod, hdiv, Fin.eta]
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2, Option.getD_some]

@[simp] theorem colEquiv_apply (L count : Nat) (r : List.Vector U8 (count * L)) (b : Fin L) :
    ((colEquiv L count r) b).1 = (List.range count).map (fun j => toGF (r.toList.getD (j * L + b) 0#u8)) :=
  rfl

theorem gfList_getD_any (l : List U8) (q : Nat) : (gfList l).getD q 0 = toGF (l.getD q 0#u8) := by
  by_cases h : q < l.length
  · rw [gfList_getD _ _ h]; simp [List.getD_eq_getElem?_getD, h]
  · rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD,
      List.getElem?_eq_none (show (gfList l).length ≤ q by rw [gfList_length]; omega),
      List.getElem?_eq_none (show l.length ≤ q by omega)]
    rfl

theorem colSum_eq_sum (Y : List GF8) (w k : Nat) : ∀ n j, j ≤ n →
    colSum Y w k j n = ((List.range' j (n - j)).map (fun r => Y.getD (r * w + k) 0)).sum := by
  intro n j hj
  induction h : n - j generalizing j with
  | zero => rw [colSum_end _ _ _ _ _ (by omega)]; simp
  | succ d ih =>
    rw [colSum_step _ _ _ _ _ (by omega), ih (j + 1) (by omega) (by omega), List.range'_succ]
    simp

/-- What a coalition holding the XOR shares with indices `cs` sees, in the
code: share `j < count` is the random bytes of row `j`; share `count` is the
output of the extracted `last_share`; any other index gives zero bytes. -/
def codeXorView (L count : Nat) (cs : List Nat) (hL : L ≤ Usize.max)
    (hR : count * L ≤ Usize.max) (s : List.Vector U8 L) (r : List.Vector U8 (count * L)) :
    List (List U8) :=
  cs.map (fun j =>
    if j < count then (List.range L).map (fun b => r.toList.getD (j * L + b) 0#u8)
    else if j = count then outVal (keyshare_core.xor.last_share (secretSlice s hL) (coeffSlice r hR))
    else (List.range L).map (fun _ => 0#u8))

theorem codeXorView_eq (L count : Nat) (cs : List Nat) (hL : L ≤ Usize.max)
    (hR : count * L ≤ Usize.max) (s : List.Vector U8 L) (r : List.Vector U8 (count * L)) :
    codeXorView L count cs hL hR s r =
      transposeView L cs.length (fun b => KeyshareV2.xorView cs (toGF (s.get b))
        ((colEquiv L count r) b).1) := by
  apply List.ext_getElem
  · simp [codeXorView, transposeView]
  intro t h1 h2
  have ht : t < cs.length := by simpa [codeXorView] using h1
  simp only [codeXorView, transposeView, List.getElem_map, List.getElem_range]
  obtain ⟨out, hout, hlen, hval⟩ := spec_ok (last_share_spec (secretSlice s hL) (coeffSlice r hR))
  have hol : out.val.length = L := by simpa [secretSlice, Slice.length] using hlen
  apply List.ext_getElem
  · split
    · simp
    · split
      · rw [hout, outVal_ok]; simp [hol]
      · simp
  intro b hb1 hb2
  have hbL : b < L := by simpa using hb2
  simp only [List.getElem_map, List.getElem_ofFn, KeyshareV2.xorView, colEquiv_apply]
  rw [List.getD_eq_getElem?_getD (l := List.map _ cs), List.getElem?_map,
    List.getElem?_eq_getElem ht, Option.map_some, Option.getD_some, KeyshareV2.xorShares,
    KeyshareV2.getD_append_single]
  simp only [List.length_map, List.length_range]
  rw [← List.getD_eq_getElem (d := 0#u8)]
  generalize cs[t] = j
  apply toGF_inj
  rw [toGF_fromGF]
  by_cases hj : j < count
  · simp [hj, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hbL]
  · by_cases hjc : j = count
    · subst hjc
      simp only [hj, ite_false, ite_true, hout, outVal_ok]
      have hv := hval b (by simpa [secretSlice, Slice.length] using hbL)
      rw [hv]
      simp only [secretSlice, coeffSlice, Slice.from_val, Slice.length, List.Vector.toList_length]
      rw [gfList_getD_vec s ⟨b, hbL⟩]
      have hL0 : 0 < L := by omega
      rw [Nat.mul_div_cancel _ hL0, colSum_eq_sum _ _ _ j 0 (Nat.zero_le _), Nat.sub_zero,
        ← List.range_eq_range']
      simp only [gfList_getD_any, Nat.zero_add]
      rfl
    · simp [hj, hjc, List.getD_eq_getElem?_getD, List.getElem?_range hbL]

/-- **The extracted `last_share` is perfectly secret.** Let `count` random
shares be drawn uniformly (the flat bytes `r`), and the last share be what the
extracted `last_share` computes. Any coalition that is missing some share
`i ≤ count` learns nothing: its view of the code's outputs is perfectly
secret. -/
theorem last_share_perfect (L count : Nat) (cs : List Nat) (i : Nat) (hi : i ≤ count)
    (hmiss : i ∉ cs) (hL : L ≤ Usize.max) (hR : count * L ≤ Usize.max) :
    PerfectlySecret (codeXorView L count cs hL hR) := by
  have base := Keyshare.parallel_perfect (ι := Fin L)
    (fun (s : GF8) (r : KeyshareV2.XorRand GF8 count) => KeyshareV2.xorView cs s r.1)
    (KeyshareV2.xor_perfect count cs i hi hmiss)
  have T := PerfectlySecret.transport base (fun (s : List.Vector U8 L) b => toGF (s.get b))
    (colEquiv L count) (transposeView L cs.length)
  have e : codeXorView L count cs hL hR = fun s r => transposeView L cs.length
      ((fun s r b => KeyshareV2.xorView cs (s b) (r b).1) (fun b => toGF (s.get b))
        (colEquiv L count r)) := by
    funext s r; exact codeXorView_eq L count cs hL hR s r
  rw [e]; exact T

/-- **XOR views have the same distribution for every secret.** -/
theorem last_share_same_distribution (L count : Nat) (cs : List Nat) (i : Nat) (hi : i ≤ count)
    (hmiss : i ∉ cs) (hL : L ≤ Usize.max) (hR : count * L ≤ Usize.max)
    (s s' : List.Vector U8 L) (v : List (List U8)) :
    viewProb (codeXorView L count cs hL hR) s v = viewProb (codeXorView L count cs hL hR) s' v :=
  PerfectlySecret.prob_eq (last_share_perfect L count cs i hi hmiss hL hR) s s' v

end KeyshareCode
