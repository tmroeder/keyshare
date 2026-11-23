/-
  The theorems of `KeyshareSpec.lean`, in the words of `KeyshareSpec/Defs.lean`.

  Each theorem here restates one of the `*_proof` theorems of `Top.lean` and
  `TextDecode.lean` using the named definitions of `Defs.lean`, and proves it
  from that theorem by unfolding the definitions and rearranging.
-/
import CodeProofs.Top
import CodeProofs.TextDecode
import KeyshareSpec.Defs

open Aeneas Aeneas.Std Result
open KeyshareSpec

namespace KeyshareCode.Readable

open keyshare_core.sharing (split_shamir split_xor combine)

theorem shamirInputs_iff {secret coeffs : Slice U8} {t n : Usize} :
    ShamirInputs secret coeffs t n ↔
      (1 ≤ t.val ∧ t.val ≤ n.val ∧ n.val ≤ 255 ∧ coeffs.length = secret.length * (t.val - 1)) := by
  simp [ShamirInputs, ValidThreshold, and_assoc]

theorem pick_length (shares : List (List U8)) (J : List Nat) : (pick shares J).length = J.length := by
  simp [pick]

/-- Distinct indices below `n` number at most `n`. -/
theorem distinct_length_le {J : List Nat} {n : Nat} (h : Distinct J n) : J.length ≤ n := by
  have hs : J.Subperm (List.range n) :=
    List.Nodup.subperm h.1 (fun x hx => List.mem_range.2 (h.2 x hx))
  simpa using hs.length_le

theorem split_shamir_shape (secret coeffs : Slice U8) (t n : Usize)
    (hfit : Fits (secret.length + 2)) (hfit' : Fits (secret.length * (t.val - 1))) :
    split_shamir secret coeffs t n ⦃ r =>
      SucceedsIff (ShamirInputs secret coeffs t n)
        (fun shares => Shaped (shareList shares) n.val (fun j => [1, j + 1]) secret.length) r ⦄ := by
  apply WP.spec_mono (split_shamir_shape_proof secret coeffs t n hfit hfit')
  intro r hr
  cases r with
  | Ok shares =>
    obtain ⟨hv, hl, hj⟩ := hr
    refine ⟨shamirInputs_iff.2 hv, hl, fun j hjn => ?_⟩
    obtain ⟨a, b⟩ := hj j hjn
    refine ⟨?_, by simpa using b⟩
    simp only [List.length_cons, List.length_nil, a]; omega
  | Err e => exact fun h => hr (shamirInputs_iff.1 h)

theorem shamir_round_trip (secret coeffs : Slice U8) (t n : Usize)
    (hin : ShamirInputs secret coeffs t n) (hfit : Fits (secret.length + 2)) :
    ReturnsShares (split_shamir secret coeffs t n) (fun shares =>
      ForEachChoice t.val n.val shares (fun chosen =>
        Recovers chosen (some t) secret ∧ Recovers chosen none secret)) := by
  unfold ReturnsShares
  apply WP.spec_mono (shamir_round_trip_proof secret coeffs t n (shamirInputs_iff.1 hin) hfit)
  rintro r ⟨shares, rfl, h⟩
  refine ⟨shares, rfl, fun J hJ hlen => ⟨?_, ?_⟩⟩
  · exact fun bytes lens he => h J hJ.1 hJ.2 hlen bytes lens he (some t) (Or.inl rfl)
  · exact fun bytes lens he => h J hJ.1 hJ.2 hlen bytes lens he none (Or.inr rfl)

theorem shamir_corrupted (secret coeffs : Slice U8) (t n : Usize)
    (hin : ShamirInputs secret coeffs t n) (hfit : Fits (secret.length + 2)) :
    ReturnsShares (split_shamir secret coeffs t n) (fun shares =>
      ForEachChoice t.val n.val shares (fun sent =>
        ∀ recv, AlteredAtMost ((sent.length - t.val) / 2) recv sent →
          NeverWrong recv (some t) secret)) := by
  unfold ReturnsShares
  apply WP.spec_mono (shamir_corrupted_proof secret coeffs t n (shamirInputs_iff.1 hin) hfit)
  rintro r ⟨shares, rfl, h⟩
  refine ⟨shares, rfl, fun J hJ hlen recv ⟨hrl, hq, hch⟩ => ?_⟩
  rw [pick_length] at hrl hq hch
  exact h J hJ.1 hJ.2 hlen recv hrl hq hch

theorem shamir_secrecy (L : Nat) (t n : Usize) (J : List Nat) (hL : Fits L)
    (hC : Fits (L * (t.val - 1))) (hvalid : ValidThreshold t n) (hsize : Fits (L + 2))
    (hJ : TooFew J t.val n.val) :
    PerfectlyHides (shamirView L t n J hL hC) :=
  KeyshareCode.PerfectlySecret.card_eq
    (KeyshareCode.shamir_view_perfect L t n J hL hC hvalid hsize hJ.1 hJ.2)

theorem shamir_secrecy_rng (L : Nat) (t n : Usize) (J : List Nat) (hL : Fits L)
    (hC : Fits (L * (t.val - 1))) (hvalid : ValidThreshold t n) (hsize : Fits (L + 2))
    (hJ : TooFew J t.val n.val) :
    HidesWithGenerator (shamirView L t n J hL hC) := fun ν D s₀ =>
  KeyshareCode.simulate_le (KeyshareCode.shamir_view_perfect L t n J hL hC hvalid hsize hJ.1 hJ.2) ν D s₀

theorem split_xor_shape (secret randoms : Slice U8) (n : Usize)
    (hfit : Fits (secret.length + 1)) (hfit' : Fits ((n.val - 1) * secret.length)) :
    split_xor secret randoms n ⦃ r =>
      SucceedsIff (XorInputs secret randoms n)
        (fun shares => Shaped (shareList shares) n.val (fun _ => [0]) secret.length) r ⦄ := by
  apply WP.spec_mono (split_xor_shape_proof secret randoms n hfit hfit')
  intro r hr
  cases r with
  | Ok shares =>
    obtain ⟨hv, hl, hj⟩ := hr
    refine ⟨hv, hl, fun j hjn => ?_⟩
    obtain ⟨a, b⟩ := hj j hjn
    refine ⟨?_, by simpa using b⟩
    simp only [List.length_cons, List.length_nil, a]; omega
  | Err e => exact hr

theorem xor_round_trip (secret randoms : Slice U8) (n : Usize)
    (hin : XorInputs secret randoms n) (hfit : Fits (secret.length + 1)) :
    ReturnsShares (split_xor secret randoms n) (fun shares =>
      ForEachChoice n.val n.val shares (fun chosen =>
        Recovers chosen none secret ∧ ∀ t : Usize, t.val ≤ n.val → Recovers chosen (some t) secret)) := by
  unfold ReturnsShares
  apply WP.spec_mono (xor_round_trip_proof secret randoms n hin hfit)
  rintro r ⟨shares, rfl, h⟩
  refine ⟨shares, rfl, fun J hJ hlen => ?_⟩
  have hJn : J.length = n.val := le_antisymm (distinct_length_le hJ) hlen
  refine ⟨fun bytes lens he => h J hJ.1 hJ.2 hJn bytes lens he none (by simp),
    fun t ht bytes lens he => h J hJ.1 hJ.2 hJn bytes lens he (some t) ?_⟩
  intro t' e; cases e; exact ht

theorem xor_secrecy (L : Nat) (n : Usize) (J : List Nat) (hL : Fits L)
    (hR : Fits ((n.val - 1) * L)) (hn : 1 ≤ n.val) (hsize : Fits (L + 1))
    (hJ : MissesOne J n.val) :
    PerfectlyHides (xorView L n J hL hR) :=
  KeyshareCode.PerfectlySecret.card_eq
    (KeyshareCode.xor_view_perfect L n J hL hR hn hsize hJ.1 hJ.2)

theorem xor_secrecy_rng (L : Nat) (n : Usize) (J : List Nat) (hL : Fits L)
    (hR : Fits ((n.val - 1) * L)) (hn : 1 ≤ n.val) (hsize : Fits (L + 1))
    (hJ : MissesOne J n.val) :
    HidesWithGenerator (xorView L n J hL hR) := fun ν D s₀ =>
  KeyshareCode.simulate_le (KeyshareCode.xor_view_perfect L n J hL hR hn hsize hJ.1 hJ.2) ν D s₀

open keyshare_core.fec (encode decode)

theorem fec_round_trip (payload : Slice U8) (k p : Usize)
    (hlay : (fecLayout payload k p).Valid) (hfit : Fits (256 * (payload.length + 20))) :
    let L := fecLayout payload k p
    encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      lines.val.length = totalLines L.bytes L.k L.p * 20 ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        recv.length = totalLines L.bytes L.k L.p * 20 →
        present.length = totalLines L.bytes L.k L.p →
        ReadCorrectly L lines.val recv.val present.val →
        EnoughRead L present.val →
        decode recv present (Slice.len payload) k p ⦃ res =>
          ∃ d, res = .Ok d ∧ d.payload.val = payload.val ∧ d.corrected.val = [] ⦄ ⦄ :=
  fec_round_trip_proof payload k p hlay hfit

theorem fec_corrupted (payload : Slice U8) (k p : Usize)
    (hlay : (fecLayout payload k p).Valid) (hfit : Fits (256 * (payload.length + 20))) :
    let L := fecLayout payload k p
    encode payload k p ⦃ r => ∃ lines, r = some lines ∧
      ∀ (recv : Slice U8) (present : Slice Bool),
        FewWrongInEachBlock L lines.val recv.val present.val →
        ∀ d, decode recv present (Slice.len payload) k p = ok (.Ok d) →
          d.payload.val = payload.val ⦄ :=
  fec_corrupted_proof payload k p hlay hfit

theorem container_round_trip {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (plaintext material id iv : Slice U8)
    (hm : material.length = 32) (hid : id.length = 5) (hiv : iv.length = 16)
    (hfit : Fits (plaintext.length + 200)) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      OpensTo inst p (alloc.vec.Vec.deref c) material plaintext.val ⦄ :=
  container_round_trip_proof inst p hp plaintext material id iv hm hid hiv hfit

theorem pipeline {P : Type} (inst : keyshare_core.container.Primitives P) (p : P)
    (hp : PrimitivesOk inst p) (plaintext material id iv coeffs : Slice U8) (t n : Usize)
    (hm : material.length = 32) (hid : id.length = 5) (hiv : iv.length = 16)
    (hfit : Fits (plaintext.length + 200)) (hin : ShamirInputs material coeffs t n) :
    keyshare_core.container.seal inst p plaintext material id iv ⦃ c =>
      ReturnsShares (split_shamir material coeffs t n) (fun shares =>
        ForEachChoice t.val n.val shares (fun chosen =>
          CombinesTo chosen (some t) (fun cm =>
            OpensTo inst p (alloc.vec.Vec.deref c) (alloc.vec.Vec.deref cm.secret) plaintext.val))) ⦄ := by
  apply WP.spec_mono (pipeline_proof inst p hp plaintext material id iv coeffs t n hm hid hiv hfit
    (shamirInputs_iff.1 hin))
  intro c hc
  unfold ReturnsShares
  apply WP.spec_mono hc
  rintro r ⟨shares, rfl, h⟩
  exact ⟨shares, rfl, fun J hJ hlen bytes lens he => h J hJ.1 hJ.2 hlen bytes lens he⟩

theorem text_round_trip {H : Type} (inst : keyshare_core.text.Hash H) (hash : H)
    (hh : HashOk inst hash) (h : keyshare_core.text.Header) (payload : Slice U8)
    (hv : keyshare_core.text.header_valid h = ok true) (hpl : payload.length = h.bytes.val)
    (hfit : Fits (1280 * (h.bytes.val + 20) + 400)) :
    let L := layoutOf h
    keyshare_core.text.encode inst hash h payload ⦃ r =>
      ∃ (bytes : alloc.vec.Vec U8) (lens : alloc.vec.Vec Usize) (out : List (List U8)),
      r = some (bytes, lens) ∧ Joined bytes.val lens.val out ∧
      ∀ (input : List (List U8)) (inB : Slice U8) (inL : Slice Usize),
        Joined inB.val inL.val input → Fits (2 * inB.length + 2) →
        OnlyLinesOf out input → out.getD 0 [] ∈ input → EnoughKept L out input →
        keyshare_core.text.decode inst hash inB inL ⦃ res =>
          ∃ d, res = .Ok d ∧ d.header = h ∧ d.fec.payload.val = payload.val ⦄ ⦄ := by
  intro L
  apply WP.spec_mono (text_round_trip_proof inst hash hh h payload hv hpl hfit)
  rintro r ⟨bytes, lens, out, hr, hb, hl, rest⟩
  exact ⟨bytes, lens, out, hr, ⟨hb, hl⟩, fun input inB inL ⟨h1, h2⟩ hf hon hhd hk =>
    rest input inB inL h1 h2 hf hon hhd hk⟩

end KeyshareCode.Readable
