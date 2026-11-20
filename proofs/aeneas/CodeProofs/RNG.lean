/-
  Secrecy of the extracted sharing code when the randomness comes from a real
  generator (such as /dev/urandom) instead of being perfectly uniform.

  A generator's output is modeled as an arbitrary distribution `ν` (any
  non-negative weights summing to 1). Its quality against a test `T` is the
  test's *advantage*: how differently `T` behaves on the generator's output
  than on uniform bytes. Assuming the generator is computationally
  indistinguishable from uniform means: every efficient test has small
  advantage.

  The theorems bound how well any test `D` on a coalition's view can
  distinguish secrets, by the advantage of two related tests on the
  generator's output. Those tests are `D` composed with the extracted sharing
  code, so they cost only slightly more than `D`. (That cost claim is a
  remark: Lean has no cost model here. The bounds themselves hold for every
  distribution and every test.)
-/
import CodeProofs.Security

open Aeneas Aeneas.Std Keyshare

namespace KeyshareCode

/-- A probability distribution on a finite type. -/
structure Dist (X : Type) [Fintype X] where
  w : X → ℝ
  nonneg : ∀ x, 0 ≤ w x
  sum_one : ∑ x, w x = 1

variable {X : Type} [Fintype X]

/-- The probability that test `T` accepts, under `ν`. -/
def Dist.prob (ν : Dist X) (T : X → Bool) : ℝ := ∑ x, if T x then ν.w x else 0

/-- The probability that `T` accepts on uniform input. -/
noncomputable def uprob (T : X → Bool) : ℝ :=
  ((Finset.univ.filter (fun x => T x = true)).card : ℝ) / Fintype.card X

/-- The advantage of test `T` in telling `ν` from uniform. -/
noncomputable def Dist.adv (ν : Dist X) (T : X → Bool) : ℝ := |ν.prob T - uprob T|

/-- Perfect secrecy, for a test on the view: under uniform randomness, the
test accepts equally often whatever the secret. -/
theorem PerfectlySecret.card_test {S R V : Type} [Fintype R] {view : S → R → V}
    (h : PerfectlySecret view) (T : V → Bool) (s s' : S) :
    (Finset.univ.filter (fun r => T (view s r) = true)).card =
      (Finset.univ.filter (fun r => T (view s' r) = true)).card := by
  obtain ⟨σ, τ, h1, h2, h3⟩ := h s s'
  apply Finset.card_nbij' σ τ
  · intro r hr; simp only [Finset.coe_filter, Finset.mem_univ, true_and, Set.mem_setOf_eq] at hr ⊢
    rw [← h3]; exact hr
  · intro r hr; simp only [Finset.coe_filter, Finset.mem_univ, true_and, Set.mem_setOf_eq] at hr ⊢
    rw [h3, h2]; exact hr
  · intro r _; exact h1 r
  · intro r _; exact h2 r

theorem abs_sub_le_of_eq (a b u u' : ℝ) (h : u = u') : |a - b| ≤ |a - u| + |b - u'| := by
  subst h
  calc |a - b| = |(a - u) - (b - u)| := by ring_nf
    _ ≤ |a - u| + |b - u| := abs_sub _ _

/-- **Fixed secrets.** If the scheme is perfectly secret, then for the
generator's output `μ` and any test `D` on views, `D` tells secrets `s` and
`s'` apart with advantage at most the sum of the advantages of `D ∘ view s`
and `D ∘ view s'` against uniform. -/
theorem distinguish_le {S R V : Type} [Fintype R] {view : S → R → V}
    (h : PerfectlySecret view) (μ : Dist R) (D : V → Bool) (s s' : S) :
    |μ.prob (fun r => D (view s r)) - μ.prob (fun r => D (view s' r))| ≤
      μ.adv (fun r => D (view s r)) + μ.adv (fun r => D (view s' r)) := by
  apply abs_sub_le_of_eq
  simp only [uprob, PerfectlySecret.card_test h D s s']

/-- **Secret and coefficients from the same generator.** Let the generator
produce the secret and the randomness together, with any joint distribution
`ν`. Then no test `D` (which may also look at the secret) tells the real
coalition view apart from the view computed from a fixed dummy secret `s₀`
with the same randomness, beyond the advantage of the two corresponding tests
on the generator's output against uniform. So the view is computationally
independent of the secret. -/
theorem simulate_le {S R V : Type} [Fintype S] [Fintype R] {view : S → R → V}
    (h : PerfectlySecret view) (ν : Dist (S × R)) (D : S → V → Bool) (s₀ : S) :
    |ν.prob (fun p => D p.1 (view p.1 p.2)) - ν.prob (fun p => D p.1 (view s₀ p.2))| ≤
      ν.adv (fun p => D p.1 (view p.1 p.2)) + ν.adv (fun p => D p.1 (view s₀ p.2)) := by
  apply abs_sub_le_of_eq
  simp only [uprob]
  congr 2
  simp only [Finset.card_filter]
  rw [Fintype.sum_prod_type, Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro s _
  have := PerfectlySecret.card_test h (D s) s s₀
  rw [Finset.card_filter, Finset.card_filter] at this
  exact this

/-- **Statistical version.** If every test has advantage at most `ε` against
the generator (its output is `ε`-close to uniform), then the coalition's view
is `2ε`-close to one computed from a dummy secret. -/
theorem simulate_le_stat {S R V : Type} [Fintype S] [Fintype R] {view : S → R → V}
    (h : PerfectlySecret view) (ν : Dist (S × R)) (ε : ℝ)
    (hε : ∀ T : S × R → Bool, ν.adv T ≤ ε) (D : S → V → Bool) (s₀ : S) :
    |ν.prob (fun p => D p.1 (view p.1 p.2)) - ν.prob (fun p => D p.1 (view s₀ p.2))| ≤ 2 * ε := by
  have := simulate_le h ν D s₀
  linarith [hε (fun p => D p.1 (view p.1 p.2)), hε (fun p => D p.1 (view s₀ p.2))]

/-! ### For the extracted code -/

/-- **The extracted `share_at`, with a real generator.** For a coalition of at
most `m` parties at non-zero points, and the secret and the coefficient bytes
drawn jointly from a generator `ν`: telling the real shares from shares of a
dummy secret is no easier than telling the generator from uniform with one of
two tests that run the extracted `share_at`. -/
theorem share_at_vs_rng (L : Nat) (m : Usize) (xs : List U8) (hL : L ≤ Usize.max)
    (hLm : L * m.val ≤ Usize.max) (hx : ∀ x ∈ xs, x ≠ 0#u8) (hm : xs.length ≤ m.val)
    (ν : Dist (List.Vector U8 L × List.Vector U8 (L * m.val)))
    (D : List.Vector U8 L → List (List U8) → Bool) (s₀ : List.Vector U8 L) :
    |ν.prob (fun p => D p.1 (codeView L m xs hL hLm p.1 p.2)) -
        ν.prob (fun p => D p.1 (codeView L m xs hL hLm s₀ p.2))| ≤
      ν.adv (fun p => D p.1 (codeView L m xs hL hLm p.1 p.2)) +
        ν.adv (fun p => D p.1 (codeView L m xs hL hLm s₀ p.2)) :=
  simulate_le (share_at_perfect L m xs hL hLm hx hm) ν D s₀

/-- **The extracted XOR sharing, with a real generator.** The same for a
coalition missing any XOR share, with the secret and the random shares drawn
jointly from `ν`. -/
theorem last_share_vs_rng (L count : Nat) (cs : List Nat) (i : Nat) (hi : i ≤ count)
    (hmiss : i ∉ cs) (hL : L ≤ Usize.max) (hR : count * L ≤ Usize.max)
    (ν : Dist (List.Vector U8 L × List.Vector U8 (count * L)))
    (D : List.Vector U8 L → List (List U8) → Bool) (s₀ : List.Vector U8 L) :
    |ν.prob (fun p => D p.1 (codeXorView L count cs hL hR p.1 p.2)) -
        ν.prob (fun p => D p.1 (codeXorView L count cs hL hR s₀ p.2))| ≤
      ν.adv (fun p => D p.1 (codeXorView L count cs hL hR p.1 p.2)) +
        ν.adv (fun p => D p.1 (codeXorView L count cs hL hR s₀ p.2)) :=
  simulate_le (last_share_perfect L count cs i hi hmiss hL hR) ν D s₀

/-- Statistical form for `share_at`: an `ε`-close generator gives views
`2ε`-close to those of a dummy secret. -/
theorem share_at_vs_rng_stat (L : Nat) (m : Usize) (xs : List U8) (hL : L ≤ Usize.max)
    (hLm : L * m.val ≤ Usize.max) (hx : ∀ x ∈ xs, x ≠ 0#u8) (hm : xs.length ≤ m.val)
    (ν : Dist (List.Vector U8 L × List.Vector U8 (L * m.val))) (ε : ℝ)
    (hε : ∀ T, ν.adv T ≤ ε) (D : List.Vector U8 L → List (List U8) → Bool)
    (s₀ : List.Vector U8 L) :
    |ν.prob (fun p => D p.1 (codeView L m xs hL hLm p.1 p.2)) -
        ν.prob (fun p => D p.1 (codeView L m xs hL hLm s₀ p.2))| ≤ 2 * ε :=
  simulate_le_stat (share_at_perfect L m xs hL hLm hx hm) ν ε hε D s₀

/-- Statistical form for XOR sharing. -/
theorem last_share_vs_rng_stat (L count : Nat) (cs : List Nat) (i : Nat) (hi : i ≤ count)
    (hmiss : i ∉ cs) (hL : L ≤ Usize.max) (hR : count * L ≤ Usize.max)
    (ν : Dist (List.Vector U8 L × List.Vector U8 (count * L))) (ε : ℝ)
    (hε : ∀ T, ν.adv T ≤ ε) (D : List.Vector U8 L → List (List U8) → Bool)
    (s₀ : List.Vector U8 L) :
    |ν.prob (fun p => D p.1 (codeXorView L count cs hL hR p.1 p.2)) -
        ν.prob (fun p => D p.1 (codeXorView L count cs hL hR s₀ p.2))| ≤ 2 * ε :=
  simulate_le_stat (last_share_perfect L count cs i hi hmiss hL hR) ν ε hε D s₀

end KeyshareCode
