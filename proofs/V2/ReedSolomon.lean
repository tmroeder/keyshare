/-
  The error correction of keyshare format 2 (one byte column of one block),
  over any field.

  A block has k data values at distinct points `dpts` (the bytes 0, ..., k-1
  in keyshare) and P parity values at further distinct points `ppts` (the bytes
  k, ..., k+P-1). Parity value j is the Lagrange interpolation of the data,
  evaluated at `ppts[j]` (what `keyshare_core::poly::lagrange_at` and `dot`
  compute).

  * `codeword_is_poly`: data and parity are the values of one polynomial of
    degree < k.
  * `erasure_decode`: any k (or more) correct values, at distinct points,
    give back every data value by Lagrange interpolation. This is what the
    printed-page decoder does with the lines whose checksums match.
  * `unique_decoding`: if two polynomials of degree < k each disagree with at
    most e of n received values, and 2e + k ≤ n, they are the same polynomial.
    `keyshare_core::poly::berlekamp_welch` returns a polynomial only after
    checking that it has degree < k and disagrees with at most (n - k) / 2
    values, so whatever it returns is the original whenever the original has
    at most (n - k) / 2 errors (`berlekamp_welch_output_correct`).
-/
import V2.Poly

open Lean.Grind

namespace KeyshareV2
open Keyshare

variable {F : Type} [Field F]

/-- The parity values: the data's Lagrange interpolation at each parity point. -/
def parity (dpts data ppts : List F) : List F := ppts.map (lagrange (dpts.zip data))

/-- The whole codeword, as (point, value) pairs: data, then parity. -/
def codeword (dpts data ppts : List F) : List (F × F) :=
  dpts.zip data ++ ppts.zip (parity dpts data ppts)

theorem mem_zip_map {l : List F} {g : F → F} {p : F × F} (h : p ∈ l.zip (l.map g)) :
    p.2 = g p.1 := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    simp only [List.map_cons, List.zip_cons_cons, List.mem_cons] at h
    rcases h with rfl | h
    · rfl
    · exact ih h

/-- Data and parity are the values of one polynomial of degree < k. -/
theorem codeword_is_poly (dpts data ppts : List F) (hlen : dpts.length = data.length)
    (hnd : dpts.Nodup) :
    ∃ f : List F, f.length ≤ dpts.length ∧ ∀ p ∈ codeword dpts data ppts, horner f p.1 = p.2 := by
  obtain ⟨f, hf, hfeq⟩ := lagrange_is_poly (dpts.zip data)
  refine ⟨f, by simpa [List.length_zip, hlen] using hf, ?_⟩
  have hmap : (dpts.zip data).map Prod.fst = dpts := List.map_fst_zip (by omega)
  intro p hp
  rcases List.mem_append.mp hp with hp | hp
  · rw [← hfeq]
    exact lagrange_at_point _ (by rw [hmap]; exact hnd) p.1 p.2 hp
  · rw [mem_zip_map hp, hfeq]

/-- **Erasure decoding.** Take any list `good` of (point, value) pairs from the
codeword, with distinct points, at least k of them. Lagrange interpolation
through `good` gives back every data value. -/
theorem erasure_decode (dpts data ppts : List F) (good : List (F × F))
    (hlen : dpts.length = data.length) (hnd : dpts.Nodup)
    (hgood : ∀ p ∈ good, p ∈ codeword dpts data ppts)
    (hgnd : (good.map Prod.fst).Nodup) (hk : dpts.length ≤ good.length) :
    ∀ p ∈ dpts.zip data, lagrange good p.1 = p.2 := by
  obtain ⟨f, hf, hcw⟩ := codeword_is_poly dpts data ppts hlen hnd
  intro p hp
  rw [lagrange_correct good f hgnd (by omega) (fun q hq => hcw q (hgood q hq))]
  exact hcw p (List.mem_append_left _ hp)

/-! ## Unique decoding -/

variable [DecidableEq F]

/-- The number of received values `pts` that `f` disagrees with. -/
def disagreements (f : List F) (pts : List (F × F)) : Nat :=
  (pts.filter (fun p => horner f p.1 != p.2)).length

theorem count_both (f g : List F) : ∀ pts : List (F × F),
    pts.length ≤ (pts.filter (fun p => horner f p.1 == p.2 && horner g p.1 == p.2)).length +
      disagreements f pts + disagreements g pts
  | [] => by simp [disagreements]
  | p :: pts => by
    have ih := count_both f g pts
    simp only [disagreements] at *
    by_cases h1 : horner f p.1 = p.2 <;> by_cases h2 : horner g p.1 = p.2 <;>
      simp [List.filter_cons, h1, h2] <;> omega

/-- **Unique decoding.** Two polynomials of degree < k that each disagree with
at most e of n received values (at distinct points), where 2e + k ≤ n, are
equal. -/
theorem unique_decoding (pts : List (F × F)) (f g : List F) (k e : Nat)
    (hnd : (pts.map Prod.fst).Nodup) (hf : f.length ≤ k) (hg : g.length ≤ k)
    (hdf : disagreements f pts ≤ e) (hdg : disagreements g pts ≤ e)
    (hn : 2 * e + k ≤ pts.length) :
    ∀ z, horner f z = horner g z := by
  let both := pts.filter (fun p => horner f p.1 == p.2 && horner g p.1 == p.2)
  have hcount : pts.length ≤ both.length + disagreements f pts + disagreements g pts :=
    count_both f g pts
  have hboth : k ≤ both.length := by omega
  have hbnd : (both.map Prod.fst).Nodup :=
    List.Nodup.sublist ((List.filter_sublist).map _) hnd
  apply poly_eq_of_agree (both.map Prod.fst) f g hbnd (by simp; omega) (by simp; omega)
  intro x hx
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hx
  have := (List.mem_filter.mp hp).2
  simp only [Bool.and_eq_true, beq_iff_eq] at this
  rw [this.1, this.2]

/-- What Berlekamp–Welch's own check guarantees. Let the original polynomial
`c` (degree < k) have at most (n - k) / 2 errors among the n received values.
Any `f` of degree < k that disagrees with at most (n - k) / 2 values, which is
exactly what `berlekamp_welch` checks before returning, equals `c`. -/
theorem berlekamp_welch_output_correct (pts : List (F × F)) (c f : List F) (k : Nat)
    (hnd : (pts.map Prod.fst).Nodup) (hc : c.length ≤ k) (hf : f.length ≤ k)
    (hk : k ≤ pts.length)
    (hdc : disagreements c pts ≤ (pts.length - k) / 2)
    (hdf : disagreements f pts ≤ (pts.length - k) / 2) :
    ∀ z, horner f z = horner c z :=
  unique_decoding pts f c k ((pts.length - k) / 2) hnd hf hc hdf hdc (by omega)

end KeyshareV2
