/-
  Sharing in keyshare format 2, over any field.

  Format 2 shares 32 bytes of key material, byte by byte, with either scheme:

  * Shamir (any T of N): byte i is shared with its own polynomial of degree
    < T with uniformly random coefficients, as in V1.
      - `shamir_key_perfect`: any T-1 shares carry no information about the
        key (V1's `bytewise_shamir_perfect` with k = 32).
      - `shamir_recover`: Lagrange interpolation at 0 through any T shares at
        distinct points gives the secret (what `keyshare_core::shamir::
        recover` computes).
      - `shamir_robust_recover`: with more than T shares, a polynomial that
        passes Berlekamp–Welch's check gives the secret, as long as at most
        (n - T) / 2 shares are corrupted.
  * XOR (all N needed): N-1 uniformly random shares, and a last share equal
    to the secret minus their sum. In GF(2^8), minus and plus are both XOR,
    which is what `keyshare_core::xor` computes.
      - `xor_recover`: all N shares sum to the secret.
      - `xor_perfect`, `xor_key_perfect`: any coalition missing at least one
        share learns nothing about the key.
-/
import V2.ReedSolomon

open Lean.Grind

namespace KeyshareV2
open Keyshare

variable {F : Type} [Field F]

/-! ## Shamir -/

theorem shareAt_eq_horner (s : F) (c : List F) (x : F) : shareAt s c x = horner (s :: c) x := rfl

/-- Any T-1 shares of the 32-byte key material reveal nothing about it. -/
theorem shamir_key_perfect (m : Nat) (xs : List F) (hx : ∀ x ∈ xs, x ≠ 0)
    (hm : xs.length ≤ m) :
    PerfectlySecret (fun (s : Fin 32 → F) (c : Fin 32 → Coeffs F m) =>
      fun i => view xs (s i) (c i).1) :=
  bytewise_shamir_perfect 32 m xs hx hm

theorem map_fst_pair (g : F → F) : ∀ l : List F, (l.map (fun x => (x, g x))).map Prod.fst = l
  | [] => rfl
  | a :: l => by simp only [List.map_cons, map_fst_pair g l]

/-- **Shamir reconstruction.** Interpolating at 0 through T or more shares
(at distinct points) of a secret shared with T - 1 coefficients gives the
secret. -/
theorem shamir_recover (s : F) (c : List F) (xs : List F) (hnd : xs.Nodup)
    (ht : c.length + 1 ≤ xs.length) :
    lagrange (xs.map (fun x => (x, shareAt s c x))) 0 = s := by
  have hfst : (xs.map (fun x => (x, shareAt s c x))).map Prod.fst = xs := map_fst_pair _ xs
  have h := lagrange_correct (xs.map (fun x => (x, shareAt s c x))) (s :: c)
    (by rw [hfst]; exact hnd) (by simpa using ht)
    (fun p hp => by
      obtain ⟨x, _, rfl⟩ := List.mem_map.mp hp
      rfl) 0
  rw [h]; simp [horner]; grind

variable [DecidableEq F] in
/-- **Robust Shamir reconstruction.** Suppose n received shares (distinct
points) of a secret `s` shared with T - 1 coefficients, at most (n - T) / 2
of them corrupted. Any polynomial of degree < T that disagrees with at most
(n - T) / 2 of them, which Berlekamp–Welch checks before returning, has value
`s` at 0. -/
theorem shamir_robust_recover (s : F) (c : List F) (t : Nat) (hc : c.length + 1 ≤ t)
    (pts : List (F × F)) (hnd : (pts.map Prod.fst).Nodup) (ht : t ≤ pts.length)
    (hbad : disagreements (s :: c) pts ≤ (pts.length - t) / 2)
    (f : List F) (hf : f.length ≤ t) (hdf : disagreements f pts ≤ (pts.length - t) / 2) :
    horner f 0 = s := by
  rw [berlekamp_welch_output_correct pts (s :: c) f t hnd (by simpa using hc) hf ht hbad hdf 0]
  simp [horner]; grind

/-! ## XOR -/

/-- The shares: the random ones, then the secret minus their sum. -/
def xorShares (s : F) (r : List F) : List F := r ++ [s - r.sum]

theorem sum_append_single : ∀ (r : List F) (x : F), (r ++ [x]).sum = r.sum + x
  | [], x => by simp; grind
  | a :: r, x => by simp only [List.cons_append, List.sum_cons, sum_append_single r x]; grind

/-- **XOR reconstruction.** All the shares sum to the secret. -/
theorem xor_recover (s : F) (r : List F) : (xorShares s r).sum = s := by
  rw [xorShares, sum_append_single]; grind

/-- Adds `d` to element `i` of a list. -/
def addAt : List F → Nat → F → List F
  | [], _, _ => []
  | a :: l, 0, d => (a + d) :: l
  | a :: l, i + 1, d => a :: addAt l i d

theorem length_addAt : ∀ (l : List F) (i : Nat) (d : F), (addAt l i d).length = l.length
  | [], _, _ => rfl
  | _ :: _, 0, _ => rfl
  | _ :: l, i + 1, d => by simp [addAt, length_addAt l i d]

theorem sum_addAt : ∀ (l : List F) (i : Nat) (d : F), i < l.length → (addAt l i d).sum = l.sum + d
  | [], _, _, h => by simp at h
  | a :: l, 0, d, _ => by simp [addAt]; grind
  | a :: l, i + 1, d, h => by
    simp only [addAt, List.sum_cons]
    rw [sum_addAt l i d (by simp at h; omega)]; grind

theorem getD_addAt : ∀ (l : List F) (i j : Nat) (d : F), j ≠ i → (addAt l i d).getD j 0 = l.getD j 0
  | [], _, _, _, _ => rfl
  | _ :: _, 0, 0, _, h => absurd rfl h
  | _ :: _, 0, _ + 1, _, _ => rfl
  | _ :: _, _ + 1, 0, _, _ => rfl
  | _ :: l, i + 1, j + 1, d, h => by
    simp only [addAt, List.getD_cons_succ]
    exact getD_addAt l i j d (by omega)

theorem addAt_add : ∀ (l : List F) (i : Nat) (a b : F), addAt (addAt l i a) i b = addAt l i (a + b)
  | [], _, _, _ => rfl
  | _ :: _, 0, a, b => by simp [addAt]; grind
  | x :: l, i + 1, a, b => by simp [addAt, addAt_add l i a b]

theorem addAt_zero : ∀ (l : List F) (i : Nat), addAt l i 0 = l
  | [], _ => rfl
  | _ :: _, 0 => by simp [addAt]; grind
  | x :: l, i + 1 => by simp [addAt, addAt_zero l i]

theorem getD_append_single (r : List F) (x : F) (j : Nat) :
    (r ++ [x]).getD j 0 = if j < r.length then r.getD j 0 else if j = r.length then x else 0 := by
  simp only [List.getD_eq_getElem?_getD]
  split
  · rw [List.getElem?_append_left (by assumption)]
  · rw [List.getElem?_append_right (by omega)]
    split
    · subst_vars; simp
    · have : j - r.length ≠ 0 := by omega
      obtain ⟨k, hk⟩ : ∃ k, j - r.length = k + 1 := ⟨j - r.length - 1, by omega⟩
      rw [hk]; simp

/-- The n random shares are `n` field elements. -/
abbrev XorRand (F : Type) (n : Nat) := {r : List F // r.length = n}

/-- What a coalition holding the shares with indices `cs` (0 to n; index n is
the computed last share) sees. -/
def xorView (cs : List Nat) (s : F) (r : List F) : List F :=
  cs.map (fun j => (xorShares s r).getD j 0)

/-- **XOR sharing is perfectly secret.** A coalition that is missing any one
of the n + 1 shares learns nothing about the secret. -/
theorem xor_perfect (n : Nat) (cs : List Nat) (i : Nat) (hi : i ≤ n) (hmiss : i ∉ cs) :
    PerfectlySecret (fun (s : F) (r : XorRand F n) => xorView cs s r.1) := by
  intro s s'
  by_cases hin : i = n
  · -- The computed share is missing: the view is just random shares.
    subst hin
    refine ⟨id, id, fun _ => rfl, fun _ => rfl, fun ⟨r, hr⟩ => ?_⟩
    simp only [xorView, xorShares, id]
    apply List.map_congr_left
    intro j hj
    have hj' : j ≠ i := fun h => hmiss (h ▸ hj)
    rw [getD_append_single, getD_append_single, hr]
    split <;> simp_all
  · -- A random share is missing: shift it by s' - s to absorb the change.
    have hlt : i < n := by omega
    let σ : XorRand F n → XorRand F n := fun r =>
      ⟨addAt r.1 i (s' - s), by rw [length_addAt, r.2]⟩
    let τ : XorRand F n → XorRand F n := fun r =>
      ⟨addAt r.1 i (s - s'), by rw [length_addAt, r.2]⟩
    refine ⟨σ, τ, ?_, ?_, ?_⟩
    · intro r; apply Subtype.ext
      show addAt (addAt r.1 i (s' - s)) i (s - s') = r.1
      rw [addAt_add]
      have : s' - s + (s - s') = 0 := by grind
      rw [this, addAt_zero]
    · intro r; apply Subtype.ext
      show addAt (addAt r.1 i (s - s')) i (s' - s) = r.1
      rw [addAt_add]
      have : s - s' + (s' - s) = 0 := by grind
      rw [this, addAt_zero]
    · intro ⟨r, hr⟩
      simp only [xorView, xorShares, σ]
      apply List.map_congr_left
      intro j hj
      have hj' : j ≠ i := fun h => hmiss (h ▸ hj)
      have hlen : (addAt r i (s' - s)).length = n := by rw [length_addAt, hr]
      rw [getD_append_single, getD_append_single, hlen, hr, getD_addAt r i j _ hj',
        sum_addAt r i _ (by omega)]
      split
      · rfl
      · split
        · grind
        · rfl

/-- Any coalition missing a share of the 32-byte key material learns nothing
about it. -/
theorem xor_key_perfect (n : Nat) (cs : List Nat) (i : Nat) (hi : i ≤ n) (hmiss : i ∉ cs) :
    PerfectlySecret (fun (s : Fin 32 → F) (r : Fin 32 → XorRand F n) =>
      fun b => xorView cs (s b) (r b).1) :=
  parallel_perfect (fun (s : F) (r : XorRand F n) => xorView cs s r.1)
    (xor_perfect n cs i hi hmiss)

end KeyshareV2
