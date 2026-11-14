/-
  Security of byte-wise Shamir secret sharing (as in github.com/tmroeder/keyshare).

  Self-contained: depends only on Lean 4 core (no Mathlib). Fields are
  `Lean.Grind.Field`, so every theorem below holds for GF(2^8), GF(2^256), or any
  other field.

  Model.  A (t, n) Shamir sharing of a secret `s` uses random coefficients
  `c = [c₁, …, c_{t-1}]` and gives party `x` the value
      f(x) = s + c₁·x + c₂·x² + … + c_{t-1}·x^{t-1}.
  A coalition holding the shares at points `xs` sees `view xs s c = xs.map f`.

  Perfect secrecy (`PerfectlySecret`).  For any two secrets s, s' there is a
  bijection σ on the randomness space with  view s r = view s' (σ r)  for all r.
  When r is sampled uniformly, that is exactly the statement that the coalition's
  view has the *same distribution* whatever the secret is, i.e. the view carries
  zero information about the secret (Shannon perfect secrecy).

  Main results
  * `shamir_perfect`        : Shamir over any field is perfectly secret against any
                              coalition of ≤ t-1 non-zero evaluation points.
  * `parallel_perfect`      : perfect secrecy is preserved by running independent
                              instances side by side (k-fold product).
  * `bytewise_shamir_perfect`: hence k independent byte-wise instances over GF(2^8)
                              give exactly the same guarantee (zero information) as
                              one instance over GF(2^(8k)).
-/

open Lean.Grind

namespace Keyshare

/-! ## Perfect secrecy and parallel composition (no algebra needed) -/

/-- `view s r` is what the adversary sees for secret `s` and randomness `r`. -/
def PerfectlySecret {S R V : Type} (view : S → R → V) : Prop :=
  ∀ s s' : S, ∃ σ τ : R → R,
    (∀ r, τ (σ r) = r) ∧ (∀ r, σ (τ r) = r) ∧ ∀ r, view s r = view s' (σ r)

/-- Running independent copies of a perfectly secret scheme in parallel — one copy
per index `i`, each with its own randomness — is perfectly secret for the whole
vector of secrets. -/
theorem parallel_perfect {ι S R V : Type} (view : S → R → V)
    (h : PerfectlySecret view) :
    PerfectlySecret (fun (s : ι → S) (r : ι → R) => fun i => view (s i) (r i)) := by
  intro s s'
  have hσ := fun i => h (s i) (s' i)
  let σ := fun i => Classical.choose (hσ i)
  have hτ := fun i => Classical.choose_spec (hσ i)
  let τ := fun i => Classical.choose (hτ i)
  have hspec := fun i => Classical.choose_spec (hτ i)
  refine ⟨fun r i => σ i (r i), fun r i => τ i (r i), ?_, ?_, ?_⟩
  · intro r; funext i; exact (hspec i).1 (r i)
  · intro r; funext i; exact (hspec i).2.1 (r i)
  · intro r; funext i; exact (hspec i).2.2 (r i)

/-! ## Polynomials as coefficient lists -/

variable {F : Type} [Field F]

/-- Horner evaluation: `horner [a₀, a₁, …] x = a₀ + a₁ x + a₂ x² + …`. -/
def horner : List F → F → F
  | [], _ => 0
  | a :: as, x => a + x * horner as x

/-- Party `x`'s Shamir share: `s + c₁ x + c₂ x² + …`. -/
def shareAt (s : F) (c : List F) (x : F) : F := s + x * horner c x

/-- What a coalition holding the shares at the points `xs` sees. -/
def view (xs : List F) (s : F) (c : List F) : List F := xs.map (shareAt s c)

/-- Coefficient-wise sum (shorter list padded with zeros). -/
def addL : List F → List F → List F
  | [], q => q
  | a :: p, [] => a :: p
  | a :: p, b :: q => (a + b) :: addL p q

def scale (r : F) (p : List F) : List F := p.map (r * ·)

/-- Multiply a polynomial by `(1 + r X)`. -/
def mulLin (r : F) (p : List F) : List F := addL p (0 :: scale r p)

theorem horner_addL (p q : List F) (x : F) :
    horner (addL p q) x = horner p x + horner q x := by
  induction p generalizing q with
  | nil => simp [addL, horner]; grind
  | cons a p ih =>
    cases q with
    | nil => simp [addL, horner]; grind
    | cons b q => simp [addL, horner, ih]; grind

theorem horner_scale (r : F) (p : List F) (x : F) :
    horner (scale r p) x = r * horner p x := by
  induction p with
  | nil => simp [scale, horner]; grind
  | cons a p ih => simp [scale, horner] at *; rw [ih]; grind

theorem horner_mulLin (r : F) (p : List F) (x : F) :
    horner (mulLin r p) x = (1 + r * x) * horner p x := by
  simp only [mulLin, horner_addL, horner, horner_scale]; grind

theorem horner_pad (p : List F) (n : Nat) (x : F) :
    horner (p ++ List.replicate n 0) x = horner p x := by
  induction p with
  | nil =>
    induction n with
    | zero => rfl
    | succ n ih => simp [List.replicate, horner] at *; rw [ih]; grind
  | cons a p ih => simp [horner] at *; rw [ih]

theorem length_addL (p q : List F) : (addL p q).length = max p.length q.length := by
  induction p generalizing q with
  | nil => simp [addL]
  | cons a p ih => cases q <;> simp [addL, ih] <;> omega

theorem addL_cancel (p q : List F) (h : p.length = q.length) :
    addL (addL p q) (scale (-1) q) = p := by
  induction p generalizing q with
  | nil => cases q <;> simp_all [addL, scale]
  | cons a p ih =>
    cases q with
    | nil => simp at h
    | cons b q =>
      simp only [addL, scale, List.map_cons] at *
      rw [ih q (by simpa using h)]; congr 1; grind

theorem addL_cancel' (p q : List F) (h : p.length = q.length) :
    addL (addL p (scale (-1) q)) q = p := by
  induction p generalizing q with
  | nil => cases q <;> simp_all [addL, scale]
  | cons a p ih =>
    cases q with
    | nil => simp at h
    | cons b q =>
      simp only [addL, scale, List.map_cons] at *
      rw [ih q (by simpa using h)]; congr 1; grind

/-! ## The interpolation step

For points `ys`, `build ys = (P, Q)` with  P(X) = ∏ (1 - X/y)  and
X·Q(X) = 1 - P(X).  So X·Q(X) is a polynomial with zero constant term that equals 1
at every point in `ys`. -/

def build : List F → List F × List F
  | [] => ([1], [])
  | y :: ys =>
    let PQ := build ys
    (mulLin (-y⁻¹) PQ.1, addL PQ.2 (scale y⁻¹ PQ.1))

theorem build_inv (ys : List F) (x : F) :
    x * horner (build ys).2 x = 1 - horner (build ys).1 x := by
  induction ys with
  | nil => simp [build, horner]; grind
  | cons y ys ih =>
    simp only [build, horner_addL, horner_scale, horner_mulLin]
    grind

theorem build_root (ys : List F) (hys : ∀ y ∈ ys, y ≠ 0) :
    ∀ y ∈ ys, horner (build ys).1 y = 0 := by
  induction ys with
  | nil => simp
  | cons y ys ih =>
    intro z hz
    simp only [build, horner_mulLin]
    have hy : y ≠ 0 := hys y (by simp)
    have hinv : y⁻¹ * y = 1 := Field.inv_mul_cancel hy
    rcases List.mem_cons.mp hz with rfl | hz
    · grind
    · rw [ih (fun w hw => hys w (by simp [hw])) z hz]; grind

theorem length_build (ys : List F) :
    (build ys).1.length = ys.length + 1 ∧ (build ys).2.length = ys.length := by
  induction ys with
  | nil => simp [build]
  | cons y ys ih =>
    simp only [build, mulLin, length_addL, scale, List.length_map, List.length_cons, ih.1, ih.2]
    omega

/-- For non-zero points `xs` (at most `m` of them) and any target `δ`, there is a
coefficient vector `d` of length `m` with `x · d(x) = δ` at every point in `xs`. -/
theorem exists_shift (xs : List F) (hx : ∀ x ∈ xs, x ≠ 0) (m : Nat)
    (hm : xs.length ≤ m) (δ : F) :
    ∃ d : List F, d.length = m ∧ ∀ x ∈ xs, x * horner d x = δ := by
  refine ⟨scale δ (build xs).2 ++ List.replicate (m - xs.length) 0, ?_, ?_⟩
  · simp [scale, (length_build xs).2]; omega
  · intro x hxs
    rw [horner_pad, horner_scale]
    have h1 := build_inv xs x
    have h2 := build_root xs hx x hxs
    grind

/-! ## Shamir is perfectly secret over any field -/

/-- Randomness space: `m = t - 1` coefficients, each uniform in `F`. -/
abbrev Coeffs (F : Type) (m : Nat) := {c : List F // c.length = m}

theorem shamir_perfect (m : Nat) (xs : List F) (hx : ∀ x ∈ xs, x ≠ 0)
    (hm : xs.length ≤ m) :
    PerfectlySecret (fun (s : F) (c : Coeffs F m) => view xs s c.1) := by
  intro s s'
  obtain ⟨d, hdlen, hd⟩ := exists_shift xs hx m hm (s - s')
  have lenσ : ∀ c : Coeffs F m, (addL c.1 d).length = m := fun c => by
    rw [length_addL, c.2, hdlen]; omega
  have lenτ : ∀ c : Coeffs F m, (addL c.1 (scale (-1) d)).length = m := fun c => by
    rw [length_addL, c.2]; simp [scale, hdlen]
  refine ⟨fun c => ⟨addL c.1 d, lenσ c⟩, fun c => ⟨addL c.1 (scale (-1) d), lenτ c⟩,
    ?_, ?_, ?_⟩
  · intro c; apply Subtype.ext; exact addL_cancel c.1 d (by rw [c.2, hdlen])
  · intro c; apply Subtype.ext; exact addL_cancel' c.1 d (by rw [c.2, hdlen])
  · intro c
    simp only [view]
    apply List.map_congr_left
    intro x hxs
    simp only [shareAt, horner_addL]
    have := hd x hxs
    grind

/-- **The byte-wise construction.**  Sharing a k-symbol secret (e.g. 32 bytes) with
k independent Shamir instances over `F` (e.g. GF(2^8)), every coalition of at most
t-1 parties learns nothing about the whole k-symbol secret: the same guarantee that
`shamir_perfect` gives for a single instance over a big field such as GF(2^256). -/
theorem bytewise_shamir_perfect (k m : Nat) (xs : List F) (hx : ∀ x ∈ xs, x ≠ 0)
    (hm : xs.length ≤ m) :
    PerfectlySecret (fun (s : Fin k → F) (c : Fin k → Coeffs F m) =>
      fun i => view xs (s i) (c i).1) :=
  parallel_perfect (fun (s : F) (c : Coeffs F m) => view xs s c.1)
    (shamir_perfect m xs hx hm)

end Keyshare
