/-
  Polynomial facts for keyshare format 2, over any field.

  Polynomials are coefficient lists, lowest degree first, evaluated with
  `Keyshare.horner` from the V1 proofs. A list of length ≤ k is a polynomial
  of degree < k.

  * `eval_zero_of_roots`: a polynomial of degree < k that vanishes at k
    distinct points is zero everywhere.
  * `poly_eq_of_agree`: two polynomials of degree < k that agree at k distinct
    points agree everywhere.
  * `lagrange_correct`: the Lagrange formula (the one `keyshare_core::poly::
    lagrange_at` computes) through k distinct points of a polynomial of degree
    < k gives that polynomial's value everywhere.
-/
import V1.Keyshare

open Lean.Grind

namespace KeyshareV2
open Keyshare

variable {F : Type} [Field F]

/-! ## Field facts -/

theorem eq_zero_of_mul_eq_zero_left {a b : F} (ha : a ≠ 0) (h : a * b = 0) : b = 0 := by
  have hi : a⁻¹ * a = 1 := Field.inv_mul_cancel ha
  calc b = (a⁻¹ * a) * b := by rw [hi]; grind
    _ = a⁻¹ * (a * b) := by grind
    _ = 0 := by rw [h]; grind

theorem mul_ne_zero_of_ne {a b : F} (ha : a ≠ 0) (hb : b ≠ 0) : a * b ≠ 0 :=
  fun h => hb (eq_zero_of_mul_eq_zero_left ha h)

theorem sub_ne_zero_of_ne {a b : F} (h : a ≠ b) : a - b ≠ 0 := by
  intro h'; apply h; grind

/-! ## Division by (z - a) -/

/-- The quotient of `g` by `(z - a)` (synthetic division). -/
def quot (a : F) : List F → List F
  | [] => []
  | _ :: [] => []
  | _ :: d :: g => horner (d :: g) a :: quot a (d :: g)

theorem horner_quot (a z : F) : ∀ g : List F,
    horner g z = (z - a) * horner (quot a g) z + horner g a
  | [] => by simp [quot, horner]; grind
  | [c] => by simp [quot, horner]; grind
  | c :: d :: g => by
    have ih := horner_quot a z (d :: g)
    simp only [quot, horner] at *
    grind

theorem length_quot (a : F) : ∀ g : List F, (quot a g).length = g.length - 1
  | [] => rfl
  | [_] => rfl
  | _ :: d :: g => by simp [quot, length_quot a (d :: g)]

/-! ## Roots and uniqueness -/

/-- A polynomial of degree < k that vanishes at k distinct points is zero. -/
theorem eval_zero_of_roots : ∀ (xs g : List F), xs.Nodup → g.length ≤ xs.length →
    (∀ x ∈ xs, horner g x = 0) → ∀ z, horner g z = 0
  | [], g, _, hlen, _, z => by
    cases g with
    | nil => rfl
    | cons _ _ => simp at hlen
  | a :: xs, g, hnd, hlen, hroot, z => by
    have hnd' := List.nodup_cons.mp hnd
    have ha : horner g a = 0 := hroot a (by simp)
    have hdiv : ∀ w, horner g w = (w - a) * horner (quot a g) w := by
      intro w; rw [horner_quot a w g, ha]; grind
    have hq : ∀ w, horner (quot a g) w = 0 := by
      apply eval_zero_of_roots xs (quot a g) hnd'.2
      · rw [length_quot]; simp at hlen; omega
      · intro x hx
        have hxa : x ≠ a := fun h => hnd'.1 (h ▸ hx)
        have h0 : (x - a) * horner (quot a g) x = 0 := by
          rw [← hdiv x]; exact hroot x (by simp [hx])
        exact eq_zero_of_mul_eq_zero_left (sub_ne_zero_of_ne hxa) h0
    rw [hdiv z, hq z]; grind

/-- `f - g` as a coefficient list. -/
def psub (f g : List F) : List F := addL f (scale (-1) g)

theorem horner_psub (f g : List F) (z : F) : horner (psub f g) z = horner f z - horner g z := by
  simp only [psub, horner_addL, horner_scale]; grind

theorem length_psub (f g : List F) : (psub f g).length = max f.length g.length := by
  simp [psub, length_addL, scale]

/-- Two polynomials of degree < k that agree at k distinct points agree
everywhere. -/
theorem poly_eq_of_agree (xs f g : List F) (hnd : xs.Nodup) (hf : f.length ≤ xs.length)
    (hg : g.length ≤ xs.length) (h : ∀ x ∈ xs, horner f x = horner g x) :
    ∀ z, horner f z = horner g z := by
  intro z
  have := eval_zero_of_roots xs (psub f g) hnd (by rw [length_psub]; omega)
    (fun x hx => by rw [horner_psub, h x hx]; grind) z
  rw [horner_psub] at this
  grind

/-! ## Lagrange interpolation -/

/-- `prodSub ys z = ∏_{y ∈ ys} (z - y)`. -/
def prodSub : List F → F → F
  | [], _ => 1
  | y :: ys, z => (z - y) * prodSub ys z

theorem prodSub_eq_zero : ∀ (ys : List F) (z : F), z ∈ ys → prodSub ys z = 0
  | [], _, h => by simp at h
  | y :: ys, z, h => by
    rcases List.mem_cons.mp h with rfl | h
    · simp [prodSub]; grind
    · simp [prodSub, prodSub_eq_zero ys z h]; grind

theorem prodSub_ne_zero : ∀ (ys : List F) (z : F), z ∉ ys → prodSub ys z ≠ 0
  | [], _, _ => by simp [prodSub]; exact (Field.zero_ne_one).symm
  | y :: ys, z, h => by
    simp only [List.mem_cons, _root_.not_or] at h
    exact mul_ne_zero_of_ne (sub_ne_zero_of_ne h.1) (prodSub_ne_zero ys z h.2)

/-- Multiplies a polynomial by `(z - y)`. -/
def mulSub (y : F) (p : List F) : List F := addL (scale (-y) p) (0 :: p)

theorem horner_mulSub (y : F) (p : List F) (z : F) :
    horner (mulSub y p) z = (z - y) * horner p z := by
  simp only [mulSub, horner_addL, horner_scale, horner]; grind

theorem length_mulSub (y : F) (p : List F) : (mulSub y p).length = p.length + 1 := by
  simp [mulSub, length_addL, scale]

/-- `∏_{y ∈ ys} (z - y)` as a coefficient list. -/
def prodPoly : List F → List F
  | [] => [1]
  | y :: ys => mulSub y (prodPoly ys)

theorem horner_prodPoly : ∀ (ys : List F) (z : F), horner (prodPoly ys) z = prodSub ys z
  | [], z => by simp [prodPoly, prodSub, horner]; grind
  | y :: ys, z => by rw [prodPoly, horner_mulSub, horner_prodPoly ys z, prodSub]

theorem length_prodPoly : ∀ ys : List F, (prodPoly ys).length = ys.length + 1
  | [] => rfl
  | y :: ys => by rw [prodPoly, length_mulSub, length_prodPoly ys]; simp

theorem not_mem_of_nodup_middle {pre rest : List F} {x : F} (h : (pre ++ x :: rest).Nodup) :
    x ∉ pre ++ rest := by
  rw [List.nodup_append] at h
  obtain ⟨_, h2, h3⟩ := h
  intro hm
  rcases List.mem_append.mp hm with hm | hm
  · exact h3 x hm x (by simp) rfl
  · exact (List.nodup_cons.mp h2).1 hm

/-- The Lagrange sum. `pre` holds the points already passed and `post` the
remaining (point, value) pairs; the term for (x, y) ∈ post is
`y · ∏_{m ≠ x} (z - x_m) · (∏_{m ≠ x} (x - x_m))⁻¹`, the product over all other
points `pre ++ post.map fst`. -/
def terms : List F → List (F × F) → F → F
  | _, [], _ => 0
  | pre, (x, y) :: post, z =>
    y * prodSub (pre ++ post.map Prod.fst) z * (prodSub (pre ++ post.map Prod.fst) x)⁻¹ +
      terms (pre ++ [x]) post z

/-- Lagrange interpolation through the points `pts`, evaluated at `z`:
`∑_j y_j ∏_{m ≠ j} (z - x_m) / (x_j - x_m)`. -/
def lagrange (pts : List (F × F)) (z : F) : F := terms [] pts z

theorem terms_at_pre : ∀ (post : List (F × F)) (pre : List F) (z : F), z ∈ pre →
    terms pre post z = 0
  | [], _, _, _ => rfl
  | (x, y) :: post, pre, z, h => by
    simp only [terms]
    rw [prodSub_eq_zero _ z (List.mem_append_left _ h),
      terms_at_pre post (pre ++ [x]) z (List.mem_append_left _ h)]
    grind

theorem terms_at_point : ∀ (post : List (F × F)) (pre : List F) (x y : F),
    (pre ++ post.map Prod.fst).Nodup → (x, y) ∈ post → terms pre post x = y
  | [], _, _, _, _, h => by simp at h
  | (x0, y0) :: post, pre, x, y, hnd, h => by
    simp only [terms]
    have hnd' : (pre ++ [x0] ++ post.map Prod.fst).Nodup := by simpa using hnd
    rcases List.mem_cons.mp h with h | h
    · obtain ⟨hx0, hy0⟩ := Prod.mk.inj h
      subst hx0; subst hy0
      have hx : x ∉ pre ++ post.map Prod.fst :=
        not_mem_of_nodup_middle (by simpa using hnd)
      have hne := prodSub_ne_zero _ x hx
      have hinv : prodSub (pre ++ post.map Prod.fst) x * (prodSub (pre ++ post.map Prod.fst) x)⁻¹ = 1 :=
        Field.mul_inv_cancel hne
      rw [terms_at_pre post (pre ++ [x]) x (by simp)]
      grind
    · have hmem : x ∈ pre ++ post.map Prod.fst :=
        List.mem_append_right _ (List.mem_map.mpr ⟨(x, y), h, rfl⟩)
      rw [prodSub_eq_zero _ x hmem, terms_at_point post (pre ++ [x0]) x y hnd' h]
      grind

/-- The Lagrange sum as a coefficient list. -/
def termsPoly : List F → List (F × F) → List F
  | _, [] => []
  | pre, (x, y) :: post =>
    addL (scale (y * (prodSub (pre ++ post.map Prod.fst) x)⁻¹) (prodPoly (pre ++ post.map Prod.fst)))
      (termsPoly (pre ++ [x]) post)

theorem horner_termsPoly : ∀ (post : List (F × F)) (pre : List F) (z : F),
    horner (termsPoly pre post) z = terms pre post z
  | [], _, _ => rfl
  | (x, y) :: post, pre, z => by
    simp only [termsPoly, terms, horner_addL, horner_scale, horner_prodPoly,
      horner_termsPoly post (pre ++ [x]) z]
    grind

theorem length_termsPoly : ∀ (post : List (F × F)) (pre : List F),
    (termsPoly pre post).length ≤ pre.length + post.length
  | [], _ => by simp [termsPoly]
  | (x, y) :: post, pre => by
    have ih := length_termsPoly post (pre ++ [x])
    simp only [termsPoly, length_addL, scale, List.length_map, length_prodPoly, List.length_append,
      List.length_cons, List.length_nil] at *
    omega

/-- **Lagrange interpolation is correct.** If `f` has degree < k (at most k
coefficients) and `pts` are k or more pairs `(x, f(x))` with distinct `x`,
then the Lagrange formula through `pts` equals `f` everywhere. -/
theorem lagrange_correct (pts : List (F × F)) (f : List F) (hnd : (pts.map Prod.fst).Nodup)
    (hlen : f.length ≤ pts.length) (hpts : ∀ p ∈ pts, horner f p.1 = p.2) :
    ∀ z, lagrange pts z = horner f z := by
  intro z
  rw [lagrange, ← horner_termsPoly]
  apply poly_eq_of_agree (pts.map Prod.fst) _ _ hnd
  · have := length_termsPoly pts []; simp at this ⊢; omega
  · simpa using hlen
  · intro x hx
    obtain ⟨⟨x', y⟩, hp, rfl⟩ := List.mem_map.mp hx
    rw [horner_termsPoly, terms_at_point pts [] x' y (by simpa using hnd) hp, hpts _ hp]

/-- The Lagrange formula reproduces each of its points. -/
theorem lagrange_at_point (pts : List (F × F)) (hnd : (pts.map Prod.fst).Nodup)
    (x y : F) (h : (x, y) ∈ pts) : lagrange pts x = y :=
  terms_at_point pts [] x y (by simpa using hnd) h

/-- The Lagrange formula is a polynomial of degree < (number of points). -/
theorem lagrange_is_poly (pts : List (F × F)) :
    ∃ f : List F, f.length ≤ pts.length ∧ ∀ z, lagrange pts z = horner f z :=
  ⟨termsPoly [] pts, by have := length_termsPoly pts []; simpa using this,
    fun z => (horner_termsPoly pts [] z).symm⟩

end KeyshareV2
