/-
  `fec`: the Reed–Solomon code of the printed format. Encoding writes, for
  each block and byte column, the values of the polynomial through the data
  lines; decoding with enough read lines returns the payload, and whatever
  it returns is right when few enough read lines are wrong.
-/
import CodeProofs.Combine

open Aeneas Aeneas.Std Result
open Keyshare KeyshareV2

namespace KeyshareCode

/-! ### Layout arithmetic -/

/-- Number of data lines (`bytes / 20`, rounded up). -/
def dataLinesN (bytes : Nat) : Nat := bytes / 20 + if bytes % 20 = 0 then 0 else 1
/-- Number of blocks (`dataLines / k`, rounded up). -/
def blocksN (bytes k : Nat) : Nat := dataLinesN bytes / k + if dataLinesN bytes % k = 0 then 0 else 1
/-- Data lines in block `b`. -/
def blockDataN (bytes k b : Nat) : Nat := min k (dataLinesN bytes - b * k)
/-- All lines. -/
def totalLinesN (bytes k p : Nat) : Nat := dataLinesN bytes + blocksN bytes k * p

theorem dataLinesN_le (bytes : Nat) : dataLinesN bytes ≤ bytes := by
  unfold dataLinesN; split <;> omega

theorem dataLinesN_bytes (bytes : Nat) : bytes ≤ dataLinesN bytes * 20 := by
  unfold dataLinesN; split <;> omega

theorem dataLinesN_pos (bytes : Nat) (h : 0 < bytes) : 0 < dataLinesN bytes := by
  unfold dataLinesN; split <;> omega

theorem blocksN_le (bytes k : Nat) (hk : 0 < k) : blocksN bytes k ≤ dataLinesN bytes := by
  unfold blocksN
  have := Nat.div_mul_le_self (dataLinesN bytes) k
  have h2 : dataLinesN bytes / k ≤ dataLinesN bytes := Nat.div_le_self _ _
  split
  · omega
  · rename_i h
    have : dataLinesN bytes / k * k < dataLinesN bytes := by
      have := Nat.mod_add_div (dataLinesN bytes) k; rw [Nat.mul_comm] at this; omega
    rcases Nat.lt_or_ge (dataLinesN bytes / k) (dataLinesN bytes) with h3 | h3
    · omega
    · have : dataLinesN bytes / k * k ≥ dataLinesN bytes * 1 :=
        Nat.mul_le_mul h3 (by omega)
      omega

/-- Block `b < blocks` starts before the end of the data lines. -/
theorem block_start_lt (bytes k b : Nat) (hk : 0 < k) (hb : b < blocksN bytes k) :
    b * k < dataLinesN bytes := by
  unfold blocksN at hb
  have := Nat.mod_add_div (dataLinesN bytes) k
  split at hb
  · rename_i h
    have : b * k < dataLinesN bytes / k * k := Nat.mul_lt_mul_of_pos_right (by omega) hk
    rw [Nat.mul_comm (dataLinesN bytes / k)] at this; omega
  · rename_i h
    have : b * k ≤ dataLinesN bytes / k * k := Nat.mul_le_mul_right _ (by omega)
    rw [Nat.mul_comm (dataLinesN bytes / k)] at this; omega

theorem blockDataN_pos (bytes k b : Nat) (hk : 0 < k) (hb : b < blocksN bytes k) :
    0 < blockDataN bytes k b := by
  have := block_start_lt bytes k b hk hb
  unfold blockDataN; omega

/-- Every block but the last has `k` data lines. -/
theorem blockDataN_full (bytes k b : Nat) (hk : 0 < k) (hb : b + 1 < blocksN bytes k) :
    blockDataN bytes k b = k := by
  have := block_start_lt bytes k (b + 1) hk hb
  unfold blockDataN; rw [Nat.add_mul, Nat.one_mul] at this; omega

/-- The data lines of blocks `0 .. b` number `min (b·k) dataLines`. -/
theorem sum_blockData (bytes k : Nat) (hk : 0 < k) : ∀ b, b ≤ blocksN bytes k →
    ((List.range b).map (blockDataN bytes k)).sum = min (b * k) (dataLinesN bytes) := by
  intro b
  induction b with
  | zero => intro; simp
  | succ b ih =>
    intro hb
    rw [List.range_succ, List.map_append, List.sum_append, ih (by omega)]
    have := block_start_lt bytes k b hk (by omega)
    simp only [List.map_singleton, List.sum_singleton, blockDataN, Nat.add_mul, Nat.one_mul]
    omega

/-- All blocks hold all the data lines. -/
theorem blocks_cover (bytes k : Nat) (hk : 0 < k) :
    dataLinesN bytes ≤ blocksN bytes k * k := by
  unfold blocksN
  have := Nat.mod_add_div (dataLinesN bytes) k
  split
  · rename_i h; rw [Nat.add_zero, Nat.mul_comm]; omega
  · rename_i h
    rw [Nat.add_mul, Nat.one_mul, Nat.mul_comm]
    have := Nat.mod_lt (dataLinesN bytes) hk
    omega

/-- The lines of blocks `0 .. b` number `b·(k + p)` for `b` before the last
block, and all lines after the last. -/
theorem sum_blockLines (bytes k p : Nat) (hk : 0 < k) : ∀ b, b ≤ blocksN bytes k →
    ((List.range b).map (fun b' => blockDataN bytes k b' + p)).sum =
      min (b * k) (dataLinesN bytes) + b * p := by
  intro b hb
  have := sum_blockData bytes k hk b hb
  induction b with
  | zero => simp
  | succ b ih =>
    rw [List.range_succ, List.map_append, List.sum_append, ih (by omega)
      (sum_blockData bytes k hk b (by omega))]
    have := block_start_lt bytes k b hk (by omega)
    simp only [List.map_singleton, List.sum_singleton, blockDataN, Nat.add_mul, Nat.one_mul]
    omega

/-! ### Specs of the layout functions -/

theorem LINE_BYTES_val : keyshare_core.fec.LINE_BYTES.val = 20 := by
  simp [keyshare_core.fec.LINE_BYTES]

theorem data_lines_spec (bytes : Usize) (h : bytes.val + 20 ≤ Usize.max) :
    keyshare_core.fec.data_lines bytes ⦃ d => d.val = dataLinesN bytes.val ⦄ := by
  unfold keyshare_core.fec.data_lines
  have h20 : keyshare_core.fec.LINE_BYTES.val = 20 := LINE_BYTES_val
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  split
  · rename_i hz
    step as ⟨r, hr⟩
    have : i1.val = 0 := by rw [hz]; rfl
    rw [hr, hi, h20]; simp [dataLinesN]; rw [h20] at hi1; omega
  · rename_i hz
    have : i1.val ≠ 0 := fun h => hz (UScalar.eq_of_val_eq (by rw [h]; rfl))
    step as ⟨r, hr⟩
    rw [hr, hi, h20]; simp [dataLinesN]; rw [h20] at hi1; omega

theorem blocks_spec (bytes k : Usize) (h : bytes.val + 20 ≤ Usize.max) (hk : 0 < k.val) :
    keyshare_core.fec.blocks bytes k ⦃ n => n.val = blocksN bytes.val k.val ⦄ := by
  unfold keyshare_core.fec.blocks
  step with data_lines_spec bytes h as ⟨d, hd⟩
  have : d.val ≤ bytes.val := by rw [hd]; exact dataLinesN_le _
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  split
  · rename_i hz
    step as ⟨r, hr⟩
    have : i1.val = 0 := by rw [hz]; rfl
    rw [hr, hi]; simp [blocksN, ← hd]; omega
  · rename_i hz
    have : i1.val ≠ 0 := fun h => hz (UScalar.eq_of_val_eq (by rw [h]; rfl))
    have : i.val + 1 ≤ Usize.max := by
      rw [hi]; have := Nat.div_le_self d.val k.val; omega
    step as ⟨r, hr⟩
    rw [hr, hi]; simp [blocksN, ← hd]; omega

theorem total_lines_spec (bytes k p : Usize) (h : 256 * (bytes.val + 20) ≤ Usize.max)
    (hk : 0 < k.val) (hp : p.val ≤ 255) :
    keyshare_core.fec.total_lines bytes k p ⦃ n => n.val = totalLinesN bytes.val k.val p.val ⦄ := by
  unfold keyshare_core.fec.total_lines
  have hd := dataLinesN_le bytes.val
  have hnb := blocksN_le bytes.val k.val hk
  step with data_lines_spec bytes (by omega) as ⟨d, hdv⟩
  step with blocks_spec bytes k (by omega) hk as ⟨nb, hnbv⟩
  have : nb.val * p.val ≤ bytes.val * 255 := by
    rw [hnbv]; exact Nat.mul_le_mul (by omega) hp
  step as ⟨i2, hi2⟩
  step as ⟨r, hr⟩
  rw [hr, hi2, hdv, hnbv]; rfl

theorem block_data_spec (bytes k b : Usize) (h : bytes.val + 20 ≤ Usize.max) (hk : 0 < k.val)
    (hb : b.val < blocksN bytes.val k.val) :
    keyshare_core.fec.block_data bytes k b ⦃ r => r.val = blockDataN bytes.val k.val b.val ⦄ := by
  unfold keyshare_core.fec.block_data
  have hs := block_start_lt bytes.val k.val b.val hk hb
  have hd := dataLinesN_le bytes.val
  step with data_lines_spec bytes h as ⟨d, hdv⟩
  step as ⟨i1, hi1⟩
  step as ⟨rest, hrest⟩
  split
  · simp only [WP.spec_ok]; rw [hrest, hi1, hdv]; unfold blockDataN; scalar_tac
  · simp only [WP.spec_ok]; unfold blockDataN; scalar_tac

theorem layout_ok_spec (bytes k p : Usize) :
    keyshare_core.fec.layout_ok bytes k p ⦃ r =>
      (r = true ↔ 0 < bytes.val ∧ 0 < k.val ∧ k.val ≤ 255 ∧ p.val ≤ 255 - k.val) ⦄ := by
  unfold keyshare_core.fec.layout_ok
  have hm : keyshare_core.fec.MAX_BLOCK_LINES.val = 255 := by simp [keyshare_core.fec.MAX_BLOCK_LINES]
  split
  · split
    · split
      · step as ⟨i, hi⟩
        simp only [WP.spec_ok, decide_eq_true_eq]
        rw [hm] at hi
        constructor
        · intro h; refine ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac⟩
        · intro h; scalar_tac
      · simp only [WP.spec_ok]; simp only [Bool.false_eq_true, false_iff, not_and]
        intro _ _ h; scalar_tac
    · simp only [WP.spec_ok]; simp only [Bool.false_eq_true, false_iff, not_and]
      intro _ h; scalar_tac
  · simp only [WP.spec_ok]; simp only [Bool.false_eq_true, false_iff, not_and]
    intro h; scalar_tac

/-! ### The encoder, as a pure model -/

/-- The byte `q` (for `q < 256`). -/
def posU8 (q : Nat) : U8 := ⟨BitVec.ofNat 8 q⟩

theorem posU8_val (q : Nat) (h : q < 256) : (posU8 q).val = q := by
  show (BitVec.ofNat 8 q).toNat = q
  rw [BitVec.toNat_ofNat]; exact Nat.mod_eq_of_lt (by simpa using h)

theorem cast_posU8 (i : Usize) (h : i.val < 256) : UScalar.cast .U8 i = posU8 i.val :=
  UScalar.eq_of_val_eq (by
    rw [UScalar.cast_val_mod_pow_of_inBounds_eq _ _ (by simpa using h), posU8_val _ h])

/-- The points `0 .. n - 1`. -/
def posL (n : Nat) : List U8 := (List.range n).map posU8

/-- The `kb` data lines of block `b`, from the zero-padded payload `P`. -/
def rowsL (P : List U8) (k b kb : Nat) : List U8 :=
  (List.range (kb * 20)).map (fun i => P.getD (b * k * 20 + i) 0#u8)

/-- The points of byte column `c` of block `b`: (line position, byte). -/
def dpts (P : List U8) (k b kb c : Nat) : List (GF8 × GF8) := colPts (posL kb) (rowsL P k b kb) 20 c

/-- Byte `c` of line `q` of block `b` in the encoding: the value at `q` of the
polynomial through the block's data, in that column. -/
def encVal (P : List U8) (bytes k b q c : Nat) : U8 :=
  fromGF (lagrange (dpts P k b (blockDataN bytes k b) c) (toGF (posU8 q)))

/-- The encoded lines of block `b`. -/
def encBlock (P : List U8) (bytes k p b : Nat) : List U8 :=
  (List.range ((blockDataN bytes k b + p) * 20)).map (fun i => encVal P bytes k b (i / 20) (i % 20))

theorem posL_nodup (n : Nat) (h : n ≤ 256) : (gfList (posL n)).Nodup := by
  unfold gfList posL
  rw [List.map_map, List.nodup_map_iff_inj_on List.nodup_range]
  intro a ha b hb hab
  simp only [List.mem_range] at ha hb
  have := congrArg (fun g : GF8 => (fromGF g).val) hab
  simp only [Function.comp, fromGF_toGF] at this
  rwa [posU8_val _ (by omega), posU8_val _ (by omega)] at this

theorem posL_getD (n j : Nat) (hj : j < n) : (gfList (posL n)).getD j 0 = toGF (posU8 j) := by
  simp [gfList, posL, List.getD_eq_getElem?_getD, hj]

/-- On data lines, the encoding is the data. -/
theorem encVal_data (P : List U8) (bytes k b q c : Nat) (hq : q < blockDataN bytes k b)
    (hkb : blockDataN bytes k b ≤ 256) (hc : c < 20) :
    encVal P bytes k b q c = P.getD (b * k * 20 + (q * 20 + c)) 0#u8 := by
  unfold encVal dpts
  have hnd : ((colPts (posL (blockDataN bytes k b)) (rowsL P k b (blockDataN bytes k b)) 20 c).map
      Prod.fst).Nodup := by rw [colPts_fst]; exact posL_nodup _ hkb
  have hmem := colPts_mem (posL (blockDataN bytes k b)) (rowsL P k b (blockDataN bytes k b)) 20 c q
    (by simpa [posL] using hq)
  rw [posL_getD _ _ hq] at hmem
  rw [lagrange_at_point _ hnd _ _ hmem, gfList_getD_any]
  simp only [fromGF_toGF, rowsL]
  rw [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range (by
    have : (q + 1) * 20 ≤ blockDataN bytes k b * 20 := Nat.mul_le_mul_right _ (by omega)
    rw [Nat.add_mul] at this; omega)]
  simp

/-! ### Specs of the encoder's loops -/

theorem block_rows_loop_spec (payload : Slice U8) (kb : Usize) (rows : alloc.vec.Vec U8)
    (start i : Usize) (hk : kb.val * 20 ≤ Usize.max) (hi : i.val ≤ kb.val * 20)
    (hs : start.val + kb.val * 20 ≤ Usize.max)
    (hr : rows.val.length + (kb.val * 20 - i.val) ≤ Usize.max) :
    keyshare_core.fec.block_rows_loop payload kb rows start i ⦃ r =>
      r.val = rows.val ++ (List.range' i.val (kb.val * 20 - i.val)).map
        (fun i' => payload.val.getD (start.val + i') 0#u8) ⦄ := by
  unfold keyshare_core.fec.block_rows_loop
  have h20 := LINE_BYTES_val
  step as ⟨n, hn⟩
  rw [h20] at hn
  if h : i < n then
    simp only [h, ite_true]
    have hin : i.val < kb.val * 20 := by scalar_tac
    step as ⟨i2, hi2⟩
    have hhead : (if i2 < Slice.len payload then (do
        let i4 ← Slice.index_usize payload i2
        alloc.vec.Vec.push rows i4) else alloc.vec.Vec.push rows 0#u8) ⦃ r1 =>
          r1.val = rows.val ++ [payload.val.getD (start.val + i.val) 0#u8] ⦄ := by
      split
      · rename_i hlt
        step as ⟨a, ha⟩
        step as ⟨r1, hr1⟩
        rw [hr1, ha]; congr 2
        rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by scalar_tac)]
        simp [hi2]
      · rename_i hge
        step as ⟨r1, hr1⟩
        rw [hr1]; congr 2
        rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by scalar_tac)]; rfl
    step with hhead as ⟨rows1, hrows1⟩
    step as ⟨i4, hi4⟩
    step with block_rows_loop_spec payload kb rows1 start i4 hk (by omega) hs
      (by rw [hrows1]; simp; omega) as ⟨r, hr'⟩
    rw [hr', hrows1, hi4, show kb.val * 20 - i.val = (kb.val * 20 - (i.val + 1)) + 1 by omega,
      List.range'_succ]
    simp
  else
    simp only [h, ite_false, WP.spec_ok]
    have : kb.val * 20 - i.val = 0 := by scalar_tac
    simp [this]
termination_by kb.val * 20 - i.val
decreasing_by all_goals scalar_tac

theorem block_rows_spec (payload : Slice U8) (k b kb : Usize)
    (hk : (b.val * k.val + kb.val) * 20 ≤ Usize.max) :
    keyshare_core.fec.block_rows payload k b kb ⦃ r =>
      r.val = rowsL payload.val k.val b.val kb.val ⦄ := by
  unfold keyshare_core.fec.block_rows
  have h20 := LINE_BYTES_val
  have e : (b.val * k.val + kb.val) * 20 = b.val * k.val * 20 + kb.val * 20 := by ring
  step as ⟨i, hi⟩
  step as ⟨start, hstart⟩
  rw [h20] at hstart
  step with block_rows_loop_spec payload kb (alloc.vec.Vec.new U8) start 0#usize (by omega)
    (by simp) (by rw [hstart, hi]; omega) (by simp; omega) as ⟨r, hr⟩
  rw [hr, hstart, hi]
  simp [rowsL, List.range_eq_range']

theorem positions_loop_spec (n : Usize) (xs : alloc.vec.Vec U8) (j : Usize) (hn : n.val ≤ 256)
    (hj : j.val ≤ n.val) (hxs : xs.val = posL j.val) :
    keyshare_core.fec.positions_loop n xs j ⦃ r => r.val = posL n.val ⦄ := by
  unfold keyshare_core.fec.positions_loop
  if h : j < n then
    simp only [h, ite_true]
    have hjn : j.val < n.val := by scalar_tac
    step as ⟨x, hx⟩
    have hxp : x = posU8 j.val := by rw [hx]; exact cast_posU8 j (by omega)
    have : xs.val.length < Usize.max := by rw [hxs]; simp [posL]; scalar_tac
    step as ⟨xs1, hxs1⟩
    step as ⟨j1, hj1⟩
    step with positions_loop_spec n xs1 j1 hn (by omega)
      (by rw [hxs1, hxs, hj1, hxp]; simp [posL, List.range_succ])
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : j.val = n.val := by scalar_tac
    rw [hxs, this]
termination_by n.val - j.val
decreasing_by all_goals scalar_tac

theorem append_loop_spec (out : alloc.vec.Vec U8) (v : Slice U8) (i : Usize)
    (hi : i.val ≤ v.val.length) (hb : out.val.length + (v.val.length - i.val) ≤ Usize.max) :
    keyshare_core.fec.append_loop out v i ⦃ r => r.val = out.val ++ v.val.drop i.val ⦄ := by
  unfold keyshare_core.fec.append_loop
  if h : i < Slice.len v then
    simp only [h, ite_true]
    have hil : i.val < v.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨a, ha⟩
    step as ⟨out1, hout1⟩
    step as ⟨i1, hi1⟩
    step with append_loop_spec out1 v i1 (by omega)
      (by simp only [hout1, List.length_append, List.length_singleton]; omega) as ⟨r, hr⟩
    rw [hr, hout1, hi1, ha]
    simp only [List.append_assoc, List.cons_append, List.nil_append]
    congr 1
    conv_rhs => rw [List.drop_eq_getElem_cons hil]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : v.val.length ≤ i.val := by scalar_tac
    simp [List.drop_eq_nil_of_le this]
termination_by v.val.length - i.val
decreasing_by all_goals (simp [Slice.length] at *; scalar_tac)

@[step]
theorem append_spec (out : alloc.vec.Vec U8) (v : Slice U8)
    (hb : out.val.length + v.val.length ≤ Usize.max) :
    keyshare_core.fec.append out v ⦃ r => r.val = out.val ++ v.val ⦄ := by
  unfold keyshare_core.fec.append
  step with append_loop_spec out v 0#usize (by simp) (by simpa using hb) as ⟨r, hr⟩
  simpa using hr

/-- The lines `j .. p - 1` after the data, in the model. -/
def parityL (P : List U8) (bytes k b kb j p : Nat) : List U8 :=
  (List.range' j (p - j)).flatMap (fun j' => (List.range 20).map (fun c => encVal P bytes k b (kb + j') c))

theorem recover_at_row (xs rows : Slice U8) (x : U8) (w : Usize) (hw : w.val = 20)
    (hy : xs.length * 20 ≤ rows.length) (hnd : (gfList xs.val).Nodup) :
    keyshare_core.shamir.recover_at xs rows w x ⦃ out =>
      out.val = (List.range 20).map (fun c => fromGF (lagrange (colPts xs.val rows.val 20 c) (toGF x))) ⦄ := by
  step with recover_at_lagrange xs rows w x (by rw [hw]; exact hy) hnd as ⟨out, h1, h2⟩
  apply List.ext_getElem
  · simp [← hw]; simpa using h1
  intro c hc1 hc2
  have hc : c < 20 := by simpa using hc2
  have := h2 c (by omega)
  rw [List.getD_eq_getElem _ _ hc1, hw] at this
  simp only [List.getElem_map, List.getElem_range]
  rw [← this]; rfl

theorem encode_block_loop_spec (P : List U8) (bytes k b : Nat) (payload : Slice U8)
    (hP : payload.val = P) (p kb : Usize) (out rows xs : alloc.vec.Vec U8) (j : Usize)
    (hkb : kb.val = blockDataN bytes k b) (hkp : kb.val + p.val ≤ 255) (hj : j.val ≤ p.val)
    (hrows : rows.val = rowsL P k b kb.val) (hxs : xs.val = posL kb.val)
    (hout : out.val.length + (p.val - j.val) * 20 ≤ Usize.max) :
    keyshare_core.fec.encode_block_loop p kb out rows xs j ⦃ r =>
      r.val = out.val ++ parityL P bytes k b kb.val j.val p.val ⦄ := by
  unfold keyshare_core.fec.encode_block_loop
  have h20 := LINE_BYTES_val
  if h : j < p then
    simp only [h, ite_true]
    have hjp : j.val < p.val := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨x, hx⟩
    have hxp : x = posU8 (kb.val + j.val) := by rw [hx, cast_posU8 i (by omega), hi]
    step with recover_at_row (alloc.vec.Vec.deref xs) (alloc.vec.Vec.deref rows) x
      keyshare_core.fec.LINE_BYTES h20
      (by simp [Slice.length, deref_val, hxs, hrows, posL, rowsL])
      (by rw [deref_val, hxs]; exact posL_nodup _ (by omega)) as ⟨par, hpar⟩
    step with append_spec out (alloc.vec.Vec.deref par)
      (by rw [deref_val, hpar]; simp; omega) as ⟨out1, hout1⟩
    step as ⟨j1, hj1⟩
    step with encode_block_loop_spec P bytes k b payload hP p kb out1 rows xs j1 hkb hkp (by omega)
      hrows hxs (by rw [hout1, deref_val, hpar]; simp; omega) as ⟨r, hr⟩
    rw [hr, hout1, deref_val, hpar, hj1, List.append_assoc]
    congr 1
    unfold parityL
    rw [show p.val - j.val = (p.val - (j.val + 1)) + 1 by omega, List.range'_succ, List.flatMap_cons]
    congr 1
    apply List.map_congr_left
    intro c _
    simp only [encVal, deref_val, hxs, hrows, dpts, hxp, hkb]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : p.val - j.val = 0 := by scalar_tac
    simp [parityL, this]
termination_by p.val - j.val
decreasing_by all_goals scalar_tac

theorem flatMap_range'_getD {β : Type} (g : Nat → List β) (n : Nat) (hg : ∀ x, (g x).length = n)
    (d : β) : ∀ m j i, i < m * n →
      ((List.range' j m).flatMap g).getD i d = (g (j + i / n)).getD (i % n) d := by
  intro m
  induction m with
  | zero => intro j i h; simp at h
  | succ m ih =>
    intro j i h
    rw [List.range'_succ, List.flatMap_cons]
    by_cases hi : i < n
    · rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [hg]; exact hi),
        ← List.getD_eq_getElem?_getD, Nat.div_eq_of_lt hi, Nat.mod_eq_of_lt hi, Nat.add_zero]
    · rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by rw [hg]; omega), hg,
        ← List.getD_eq_getElem?_getD, ih (j + 1) (i - n) (by rw [Nat.succ_mul] at h; omega)]
      have hn : 0 < n := by rcases Nat.eq_zero_or_pos n with h0 | h0 <;> [subst h0; exact h0]; simp at h
      have e1 : (i - n) / n + 1 = i / n := by
        rw [← Nat.add_div_right _ hn, Nat.sub_add_cancel (by omega)]
      have e2 : (i - n) % n = i % n := by
        conv_rhs => rw [← Nat.sub_add_cancel (show n ≤ i by omega), Nat.add_mod_right]
      rw [e2]
      congr 2; omega

/-- The model of a block is its data lines, then its parity lines. -/
theorem encBlock_eq (P : List U8) (bytes k p b : Nat) (hkb : blockDataN bytes k b + p ≤ 256) :
    encBlock P bytes k p b = rowsL P k b (blockDataN bytes k b) ++
      parityL P bytes k b (blockDataN bytes k b) 0 p := by
  set kb := blockDataN bytes k b with hkbdef
  apply List.ext_getElem
  · simp [encBlock, rowsL, parityL, List.length_flatMap, Nat.add_mul, ← hkbdef]
  intro i h1 h2
  have hi : i < (kb + p) * 20 := by simpa [encBlock] using h1
  simp only [encBlock, List.getElem_map, List.getElem_range]
  by_cases hik : i < kb * 20
  · rw [List.getElem_append_left (by simpa [rowsL] using hik)]
    rw [encVal_data P bytes k b (i / 20) (i % 20) (by omega) (by omega) (by omega)]
    simp only [rowsL, List.getElem_map, List.getElem_range]
    congr 2; omega
  · rw [List.getElem_append_right (by simpa [rowsL] using hik)]
    simp only [rowsL, List.length_map, List.length_range]
    have hq : i - kb * 20 < p * 20 := by rw [Nat.add_mul] at hi; omega
    rw [← List.getD_eq_getElem (d := 0#u8)]
    unfold parityL
    simp only [Nat.sub_zero]
    rw [flatMap_range'_getD _ 20 (by simp) 0#u8 p 0 _ hq]
    rw [List.getD_eq_getElem _ _ (by simp; omega)]
    simp only [List.getElem_map, List.getElem_range]
    congr 1
    · omega
    · omega

theorem encode_block_spec (P : List U8) (bytes k b : Nat) (payload : Slice U8)
    (hP : payload.val = P) (kU pU bU kbU : Usize) (out : alloc.vec.Vec U8)
    (hk : kU.val = k) (hbU : bU.val = b) (hkb : kbU.val = blockDataN bytes k b)
    (hkp : kbU.val + pU.val ≤ 255) (hb : b < blocksN bytes k) (hk0 : 0 < k)
    (hsz : (b * k + kbU.val) * 20 ≤ Usize.max)
    (hout : out.val.length + (kbU.val + pU.val) * 20 ≤ Usize.max) :
    keyshare_core.fec.encode_block payload kU pU bU kbU out ⦃ r =>
      r.val = out.val ++ encBlock P bytes k pU.val b ⦄ := by
  unfold keyshare_core.fec.encode_block
  step with block_rows_spec payload kU bU kbU (by rw [hk, hbU]; exact hsz) as ⟨rows, hrows⟩
  rw [hP, hk, hbU] at hrows
  step with append_spec out (alloc.vec.Vec.deref rows)
    (by rw [deref_val, hrows]; simp [rowsL, Nat.add_mul] at hout ⊢; omega) as ⟨out1, hout1⟩
  step with positions_loop_spec kbU (alloc.vec.Vec.new U8) 0#usize (by omega) (by simp)
    (by simp [posL]) as ⟨xs, hxs⟩
  step with encode_block_loop_spec P bytes k b payload hP pU kbU out1 rows xs 0#usize hkb hkp
    (by simp) hrows hxs (by rw [hout1, deref_val, hrows]; simp [rowsL, Nat.add_mul] at hout ⊢; omega)
    as ⟨out2, hout2⟩
  simp only [lift, alloc.vec.Vec.deref_mut]
  step with sharing_wipe_spec
  rw [hout2, hout1, deref_val, hrows, encBlock_eq P bytes k pU.val b (by omega), ← hkb]
  simp

/-- The model of the whole encoding: the blocks one after another. -/
def encLines (P : List U8) (bytes k p : Nat) : List U8 :=
  (List.range (blocksN bytes k)).flatMap (encBlock P bytes k p)

theorem encBlocks_length (P : List U8) (bytes k p : Nat) (hk : 0 < k) (b : Nat)
    (hb : b ≤ blocksN bytes k) :
    ((List.range b).flatMap (encBlock P bytes k p)).length =
      (min (b * k) (dataLinesN bytes) + b * p) * 20 := by
  rw [← sum_blockLines bytes k p hk b hb]
  clear hb
  induction b with
  | zero => simp
  | succ b ih =>
    rw [List.range_succ, List.flatMap_append, List.length_append, ih, List.map_append,
      List.sum_append]
    simp [encBlock, Nat.add_mul]

theorem total_lines_bound (bytes k p : Nat) (hk : 0 < k) (hp : p ≤ 255) :
    totalLinesN bytes k p * 20 ≤ 256 * (bytes + 20) := by
  unfold totalLinesN
  have h1 := blocksN_le bytes k hk
  have h2 : blocksN bytes k * p ≤ dataLinesN bytes * 255 := Nat.mul_le_mul h1 hp
  have h3 : dataLinesN bytes * 20 ≤ bytes + 19 := by unfold dataLinesN; split <;> omega
  nlinarith

theorem encode_loop_spec (payload : Slice U8) (kU pU : Usize) (out : alloc.vec.Vec U8) (nb b : Usize)
    (hk : 0 < kU.val) (hkp : kU.val + pU.val ≤ 255) (hnb : nb.val = blocksN payload.length kU.val)
    (hb : b.val ≤ nb.val) (hsz : 256 * (payload.length + 20) ≤ Usize.max)
    (hout : out.val = (List.range b.val).flatMap (encBlock payload.val payload.length kU.val pU.val)) :
    keyshare_core.fec.encode_loop payload kU pU out nb b ⦃ r =>
      r.val = encLines payload.val payload.length kU.val pU.val ⦄ := by
  unfold keyshare_core.fec.encode_loop
  if h : b < nb then
    simp only [h, ite_true]
    have hbn : b.val < blocksN payload.length kU.val := by scalar_tac
    have hs := block_start_lt payload.length kU.val b.val hk hbn
    have hdl := dataLinesN_le payload.length
    step with block_data_spec (Slice.len payload) kU b (by simp [Slice.length] at hsz ⊢; omega) hk
      (by simpa using hbn)
      as ⟨kb, hkb⟩
    simp only [Slice.len_val] at hkb
    have hkbk : kb.val ≤ kU.val := by rw [hkb]; unfold blockDataN; omega
    have hlen := encBlocks_length payload.val payload.length kU.val pU.val hk b.val (by omega)
    have htot := total_lines_bound payload.length kU.val pU.val hk (by omega)
    have hcover : (min (b.val * kU.val) (dataLinesN payload.length) + b.val * pU.val) +
        (kb.val + pU.val) ≤ totalLinesN payload.length kU.val pU.val := by
      have := sum_blockLines payload.length kU.val pU.val hk (b.val + 1) (by omega)
      rw [List.range_succ, List.map_append, List.sum_append, sum_blockLines _ _ _ hk _ (by omega)] at this
      simp only [List.map_singleton, List.sum_singleton] at this
      have h2 : min ((b.val + 1) * kU.val) (dataLinesN payload.length) + (b.val + 1) * pU.val ≤
          totalLinesN payload.length kU.val pU.val := by
        unfold totalLinesN
        have := blocks_cover payload.length kU.val hk
        have : (b.val + 1) * pU.val ≤ blocksN payload.length kU.val * pU.val :=
          Nat.mul_le_mul_right _ (by omega)
        omega
      rw [hkb]; omega
    step with encode_block_spec payload.val payload.length kU.val b.val payload rfl kU pU b kb out rfl rfl
      hkb (by omega) hbn hk
      (by have : (b.val * kU.val + kb.val) * 20 ≤ (dataLinesN payload.length) * 20 := by
            rw [hkb]; unfold blockDataN; apply Nat.mul_le_mul_right; omega
          have : dataLinesN payload.length * 20 ≤ payload.length + 19 := by
            unfold dataLinesN; split <;> omega
          omega)
      (by rw [hout, hlen]; nlinarith) as ⟨out1, hout1⟩
    step as ⟨b1, hb1⟩
    step with encode_loop_spec payload kU pU out1 nb b1 hk hkp hnb (by omega) hsz
      (by rw [hout1, hout, hb1, List.range_succ, List.flatMap_append]; simp)
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : b.val = nb.val := by scalar_tac
    rw [hout, this, hnb]; rfl
termination_by nb.val - b.val
decreasing_by all_goals scalar_tac

/-- **The encoder.** With a valid layout, `encode` returns the model's lines. -/
theorem encode_spec (payload : Slice U8) (k p : Usize)
    (hlay : 0 < payload.length ∧ 0 < k.val ∧ k.val + p.val ≤ 255)
    (hsz : 256 * (payload.length + 20) ≤ Usize.max) :
    keyshare_core.fec.encode payload k p ⦃ r =>
      ∃ lines, r = some lines ∧ lines.val = encLines payload.val payload.length k.val p.val ⦄ := by
  unfold keyshare_core.fec.encode
  step with layout_ok_spec (Slice.len payload) k p as ⟨ok, hok⟩
  have : ok = true := hok.mpr ⟨by simpa using hlay.1, hlay.2.1, by omega, by omega⟩
  simp only [this, ite_true]
  step with blocks_spec (Slice.len payload) k (by simp [Slice.length] at hsz ⊢; omega) hlay.2.1
    as ⟨nb, hnb⟩
  simp only [Slice.len_val] at hnb
  step with encode_loop_spec payload k p (alloc.vec.Vec.new U8) nb 0#usize hlay.2.1 hlay.2.2
    hnb (by simp) hsz (by simp) as ⟨out, hout⟩
  exact ⟨out, rfl, hout⟩

/-! ### Indexing the model -/

theorem flatMap_range_split {β : Type} (f : Nat → List β) (n b : Nat) (hb : b < n) :
    (List.range n).flatMap f =
      (List.range b).flatMap f ++ (f b ++ (List.range' (b + 1) (n - b - 1)).flatMap f) := by
  have e1 : List.range n = List.range b ++ (b :: List.range' (b + 1) (n - b - 1)) := by
    apply List.ext_getElem
    · simp; omega
    · intro i h1 h2
      simp only [List.getElem_range]
      by_cases hi : i < b
      · rw [List.getElem_append_left (by simpa using hi)]; simp
      · rw [List.getElem_append_right (by simpa using hi)]
        simp only [List.length_range]
        by_cases hib : i = b
        · subst hib; simp
        · rw [List.getElem_cons]
          simp only [show i - b ≠ 0 by omega, _root_.dite_false, List.getElem_range']
          omega
  rw [e1, List.flatMap_append, List.flatMap_cons]

theorem encLines_getD (P : List U8) (bytes k p b q c : Nat) (hk : 0 < k)
    (hb : b < blocksN bytes k) (hq : q < blockDataN bytes k b + p) (hc : c < 20) :
    (encLines P bytes k p).getD ((b * (k + p) + q) * 20 + c) 0#u8 = encVal P bytes k b q c := by
  unfold encLines
  rw [flatMap_range_split _ _ b hb]
  have hlen := encBlocks_length P bytes k p hk b (by omega)
  have hs := block_start_lt bytes k b hk hb
  have hmin : min (b * k) (dataLinesN bytes) = b * k := by omega
  rw [hmin] at hlen
  have hidx : (b * (k + p) + q) * 20 + c = ((List.range b).flatMap (encBlock P bytes k p)).length +
      (q * 20 + c) := by rw [hlen]; ring
  have hlt : q * 20 + c < (blockDataN bytes k b + p) * 20 := by
    have := Nat.mul_le_mul_right 20 (show q + 1 ≤ blockDataN bytes k b + p by omega)
    rw [Nat.add_mul] at this; omega
  rw [hidx, List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega), Nat.add_sub_cancel_left,
    List.getElem?_append_left (by simpa [encBlock] using hlt)]
  simp only [encBlock, List.getElem?_map, List.getElem?_range hlt]
  simp only [Option.map_some, Option.getD_some]
  congr 1
  · omega
  · omega

/-! ### Interpolation through honest points -/

theorem lagrange_base_eq (xs ys : List U8) (w t c : Nat) (F : List GF8) (hnd : (gfList xs).Nodup)
    (ht : t ≤ xs.length) (hF : F.length ≤ t)
    (hon : ∀ j < xs.length, horner F ((gfList xs).getD j 0) = (gfList ys).getD (j * w + c) 0) :
    ∀ z, lagrange (colPts (xs.take t) ys w c) z = horner F z := by
  apply lagrange_correct
  · rw [colPts_fst]; exact List.Nodup.sublist ((List.take_sublist _ _).map _) hnd
  · rw [colPts_length]; simp; omega
  · intro pt hp
    obtain ⟨j, hj, rfl⟩ := colPts_mem_inv _ _ _ _ pt hp
    simp at hj
    rw [gfList_take_getD _ _ _ hj.1]
    exact hon j hj.2

/-! ### The decoder's loops -/

/-- The positions of the read lines among `start .. start + len`. -/
def readPos (present : List Bool) (start len : Nat) : List U8 :=
  ((List.range len).filter (fun q => present.getD (start + q) false)).map posU8

theorem read_positions_loop_spec (present : Slice Bool) (start len : Usize) (xs : alloc.vec.Vec U8)
    (q : Usize) (hq : q.val ≤ len.val) (hlen : len.val ≤ 255)
    (hp : start.val + len.val ≤ present.length)
    (hxs : xs.val = ((List.range q.val).filter (fun q' => present.val.getD (start.val + q') false)).map posU8) :
    keyshare_core.fec.read_positions_loop present start len xs q ⦃ r =>
      r.val = readPos present.val start.val len.val ⦄ := by
  unfold keyshare_core.fec.read_positions_loop
  if h : q < len then
    simp only [h, ite_true]
    have hql : q.val < len.val := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨bb, hbb⟩
    have hbv : bb = present.val.getD (start.val + q.val) false := by
      have hlt : start.val + q.val < present.val.length := by simp [Slice.length] at hp; omega
      rw [hbb, List.getD_eq_getElem?_getD]; simp [hi, List.getElem?_eq_getElem hlt]
    have hxl : xs.val.length < Usize.max := by
      rw [hxs]; simp
      have := List.length_filter_le (fun q' => present.val.getD (start.val + q') false) (List.range q.val)
      simp at this; scalar_tac
    have hstep : (if bb then (do
        let i1 ← lift (UScalar.cast .U8 q)
        alloc.vec.Vec.push xs i1) else ok xs) ⦃ xs1 =>
          xs1.val = ((List.range (q.val + 1)).filter
            (fun q' => present.val.getD (start.val + q') false)).map posU8 ⦄ := by
      rw [List.range_succ, List.filter_append]
      split
      · rename_i hb
        step as ⟨x, hx⟩
        step as ⟨xs1, hxs1⟩
        have hb' : (present.val[start.val + q.val]?).getD false = true := by
          rw [← List.getD_eq_getElem?_getD, ← hbv, hb]
        rw [hxs1, hxs, hx, cast_posU8 q (by omega)]
        simp [hb']
      · rename_i hb
        have hb' : (present.val[start.val + q.val]?).getD false = false := by
          rw [← List.getD_eq_getElem?_getD, ← hbv]; simpa using hb
        simp only [WP.spec_ok]
        rw [hxs]
        simp [hb']
    step with hstep as ⟨xs1, hxs1⟩
    step as ⟨q1, hq1⟩
    step with read_positions_loop_spec present start len xs1 q1 (by omega) hlen hp (by rw [hxs1, hq1])
    assumption
  else
    simp only [h, ite_false, WP.spec_ok]
    have : q.val = len.val := by scalar_tac
    rw [hxs, this]; rfl
termination_by len.val - q.val
decreasing_by all_goals scalar_tac

theorem readPos_val (present : List Bool) (start len : Nat) (j : Nat)
    (hj : j < (readPos present start len).length) (hlen : len ≤ 256) :
    ((readPos present start len).getD j 0#u8).val < len ∧
      present.getD (start + ((readPos present start len).getD j 0#u8).val) false = true := by
  unfold readPos at hj ⊢
  rw [List.getD_eq_getElem _ _ hj, List.getElem_map]
  have hm := List.getElem_mem (l := (List.range len).filter (fun q => present.getD (start + q) false))
    (n := j) (by simpa using hj)
  rw [List.mem_filter, List.mem_range] at hm
  rw [posU8_val _ (by omega)]
  exact ⟨hm.1, by simpa using hm.2⟩

theorem readPos_nodup (present : List Bool) (start len : Nat) (hlen : len ≤ 256) :
    (gfList (readPos present start len)).Nodup := by
  unfold gfList readPos
  rw [List.map_map]
  apply List.Nodup.map_on
  · intro a ha b hb hab
    simp only [List.mem_filter, List.mem_range] at ha hb
    have := congrArg (fun g : GF8 => (fromGF g).val) hab
    simp only [Function.comp, fromGF_toGF] at this
    rwa [posU8_val _ (by omega), posU8_val _ (by omega)] at this
  · exact List.Nodup.filter _ List.nodup_range

/-- The read lines, one after another. -/
def readVals (lines : List U8) (start : Nat) (xs : List U8) : List U8 :=
  xs.flatMap (fun x => (List.range 20).map (fun c => lines.getD ((start + x.val) * 20 + c) 0#u8))

theorem read_line_loop_spec (lines : Slice U8) (ys : alloc.vec.Vec U8) (base c : Usize)
    (hc : c.val ≤ 20) (hb : base.val + 20 ≤ lines.length)
    (hys : ys.val.length + (20 - c.val) ≤ Usize.max) :
    keyshare_core.fec.read_lines_loop0_loop0 lines ys base c ⦃ r =>
      r.val = ys.val ++ (List.range' c.val (20 - c.val)).map (fun c' => lines.val.getD (base.val + c') 0#u8) ⦄ := by
  unfold keyshare_core.fec.read_lines_loop0_loop0
  have h20 := LINE_BYTES_val
  if h : c < keyshare_core.fec.LINE_BYTES then
    simp only [h, ite_true]
    have hc20 : c.val < 20 := by rw [← h20]; scalar_tac
    step as ⟨i, hi⟩
    step as ⟨a, ha⟩
    step as ⟨ys1, hys1⟩
    step as ⟨c1, hc1⟩
    step with read_line_loop_spec lines ys1 base c1 (by omega) hb
      (by rw [hys1]; simp; omega) as ⟨r, hr⟩
    rw [hr, hys1, hc1, show 20 - c.val = (20 - (c.val + 1)) + 1 by omega, List.range'_succ]
    simp only [List.map_cons, List.append_assoc, List.cons_append, List.nil_append]
    congr 2
    rw [ha, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simp [Slice.length] at hb; omega)]
    simp [hi]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : c.val = 20 := by rw [← h20]; scalar_tac
    simp [this]
termination_by 20 - c.val
decreasing_by all_goals scalar_tac

theorem read_lines_loop_spec (lines : Slice U8) (start : Usize) (xs : Slice U8)
    (ys : alloc.vec.Vec U8) (j : Usize) (hj : j.val ≤ xs.length)
    (hb : ∀ x ∈ xs.val, (start.val + x.val) * 20 + 20 ≤ lines.length)
    (hys : ys.val.length + (xs.length - j.val) * 20 ≤ Usize.max) :
    keyshare_core.fec.read_lines_loop0 lines start xs ys j ⦃ r =>
      r.val = ys.val ++ readVals lines.val start.val (xs.val.drop j.val) ⦄ := by
  unfold keyshare_core.fec.read_lines_loop0
  have h20 := LINE_BYTES_val
  if h : j < Slice.len xs then
    simp only [h, ite_true]
    have hjx : j.val < xs.val.length := by simp [Slice.length] at *; scalar_tac
    step as ⟨x, hx⟩
    have hxm : x ∈ xs.val := by rw [hx]; exact List.getElem_mem _
    have hxb := hb x hxm
    step as ⟨i2, hi2⟩
    have hi2v : i2.val = x.val := by rw [hi2]; simp
    step as ⟨i3, hi3⟩
    step as ⟨base, hbase⟩
    rw [h20] at hbase
    step with read_line_loop_spec lines ys base 0#usize (by simp)
      (by rw [hbase, hi3, hi2v]; exact hxb)
      (by simp [Slice.length] at hys ⊢; omega) as ⟨ys1, hys1⟩
    step as ⟨j1, hj1⟩
    step with read_lines_loop_spec lines start xs ys1 j1 (by simp [Slice.length]; omega) hb
      (by rw [hys1]; simp [Slice.length] at hys ⊢; omega) as ⟨r, hr⟩
    rw [hr, hys1, hj1, List.append_assoc]
    congr 1
    conv_rhs => rw [List.drop_eq_getElem_cons hjx]
    simp only [readVals, List.flatMap_cons, Nat.sub_zero, ← List.range_eq_range']
    congr 1
    apply List.map_congr_left
    intro c _
    rw [hbase, hi3, hi2v, hx]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : xs.val.length ≤ j.val := by simp [Slice.length] at *; scalar_tac
    simp [List.drop_eq_nil_of_le this, readVals]
termination_by xs.length - j.val
decreasing_by all_goals scalar_tac

/-! ### Decoding one block -/

/-- `kb` rows whose byte `c` of row `q` is `G q c`. -/
def rowsOf (kb : Nat) (G : Nat → Nat → U8) : List U8 :=
  (List.range' 0 kb).flatMap (fun q => (List.range 20).map (fun c => G q c))

theorem rowsOf_length (kb : Nat) (G : Nat → Nat → U8) : (rowsOf kb G).length = kb * 20 := by
  simp [rowsOf, List.length_flatMap, List.sum_replicate, Nat.mul_comm]

theorem rowsOf_getD (kb : Nat) (G : Nat → Nat → U8) (q c : Nat) (hq : q < kb) (hc : c < 20) :
    (rowsOf kb G).getD (q * 20 + c) 0#u8 = G q c := by
  unfold rowsOf
  rw [flatMap_range'_getD _ 20 (by simp) 0#u8 kb 0 _ (by nlinarith)]
  rw [List.getD_eq_getElem _ _ (by simp; omega)]
  simp only [List.getElem_map, List.getElem_range]
  congr 1
  · omega
  · omega

theorem fast_rows_spec (ys : Slice U8) (kb : Usize) (out base : alloc.vec.Vec U8) (q : Usize)
    (hnd : (gfList base.val).Nodup) (hbl : base.val.length * 20 ≤ ys.length)
    (hq : q.val ≤ kb.val) (hkb : kb.val ≤ 256)
    (hout : out.val.length + (kb.val - q.val) * 20 ≤ Usize.max) :
    keyshare_core.fec.decode_block_loop0 ys kb out base q ⦃ r =>
      r.val = out.val ++ (List.range' q.val (kb.val - q.val)).flatMap (fun q' => (List.range 20).map
        (fun c => fromGF (lagrange (colPts base.val ys.val 20 c) (toGF (posU8 q'))))) ⦄ := by
  unfold keyshare_core.fec.decode_block_loop0
  have h20 := LINE_BYTES_val
  if h : q < kb then
    simp only [h, ite_true]
    have hqk : q.val < kb.val := by scalar_tac
    step as ⟨x, hx⟩
    have hxp : x = posU8 q.val := by rw [hx]; exact cast_posU8 q (by omega)
    step with recover_at_row (alloc.vec.Vec.deref base) ys x keyshare_core.fec.LINE_BYTES h20
      (by simpa [Slice.length, deref_val] using hbl) (by rw [deref_val]; exact hnd) as ⟨row, hrow⟩
    step with append_spec out (alloc.vec.Vec.deref row)
      (by rw [deref_val, hrow]; simp; omega) as ⟨out1, hout1⟩
    simp only [lift, alloc.vec.Vec.deref_mut]
    step with sharing_wipe_spec
    step as ⟨q1, hq1⟩
    step with fast_rows_spec ys kb out1 base q1 hnd hbl (by omega) hkb
      (by rw [hout1, deref_val, hrow]; simp; omega) as ⟨r, hr⟩
    rw [hr, hout1, deref_val, hrow, hq1, List.append_assoc, deref_val, hxp,
      show kb.val - q.val = (kb.val - (q.val + 1)) + 1 by omega, List.range'_succ, List.flatMap_cons]
  else
    simp only [h, ite_false, WP.spec_ok]
    have : kb.val - q.val = 0 := by scalar_tac
    simp [this]
termination_by kb.val - q.val
decreasing_by all_goals scalar_tac

/-- **Decoding a block whose read lines are all right.** If the read lines
(positions `xs`, contents `ys`) lie on polynomials `F c` of degree < kb (one
per byte column), the block decodes, on the fast path, to the values of
`F c` at `0 .. kb - 1`. -/
theorem decode_block_complete (xs ys : Slice U8) (kb b start : Usize) (out : alloc.vec.Vec U8)
    (corrected : alloc.vec.Vec Usize) (F : Nat → List GF8)
    (hnd : (gfList xs.val).Nodup) (hkb : kb.val ≤ xs.length) (hkb2 : kb.val ≤ 256)
    (hys : xs.length * 20 ≤ ys.length) (hF : ∀ c < 20, (F c).length ≤ kb.val)
    (hon : ∀ j < xs.length, ∀ c < 20,
      horner (F c) ((gfList xs.val).getD j 0) = (gfList ys.val).getD (j * 20 + c) 0)
    (hout : out.val.length + kb.val * 20 ≤ Usize.max) :
    keyshare_core.fec.decode_block xs ys kb b start out corrected ⦃ r =>
      r.1 = .Ok () ∧ r.2.1.val = out.val ++ rowsOf kb.val
        (fun q c => fromGF (horner (F c) (toGF (posU8 q)))) ∧ r.2.2 = corrected ⦄ := by
  unfold keyshare_core.fec.decode_block
  have h20 := LINE_BYTES_val
  have hndt : (gfList (xs.val.take kb.val)).Nodup := List.Nodup.sublist ((List.take_sublist _ _).map _) hnd
  have hbase : ∀ c < 20, ∀ z, lagrange (colPts (xs.val.take kb.val) ys.val 20 c) z = horner (F c) z :=
    fun c hc => lagrange_base_eq xs.val ys.val 20 kb.val c (F c) hnd (by simpa [Slice.length] using hkb)
      (hF c hc) (fun j hj => hon j (by simpa [Slice.length] using hj) c hc)
  step with consistent_spec xs ys kb keyshare_core.fec.LINE_BYTES hkb hndt (by rw [h20]; exact hys)
    as ⟨bc, hbc⟩
  rw [h20] at hbc
  have hbt : bc = true := by
    rw [hbc]
    intro j hj1 hj2 c hc
    rw [hbase c hc]
    exact hon j hj2 c hc
  simp only [hbt, ite_true]
  step with prefix_spec xs kb hkb as ⟨base, hbasev⟩
  step with fast_rows_spec ys kb out base 0#usize (by rw [hbasev]; exact hndt)
    (by rw [hbasev]; simp; have := Nat.mul_le_mul_right 20 (show min kb.val xs.val.length ≤ xs.length by
      simp [Slice.length]); simp [Slice.length] at hys this ⊢; omega)
    (by simp) hkb2 (by simpa using hout) as ⟨out1, hout1⟩
  rw [hout1, Nat.sub_zero, hbasev]
  congr 1
  unfold rowsOf
  apply List.flatMap_congr
  intro q _
  apply List.map_congr_left
  intro c hc
  rw [hbase c (by simpa using hc)]

/-! ### Decoding with honest read lines -/

theorem posU8_self (x : U8) : posU8 x.val = x :=
  UScalar.eq_of_val_eq (posU8_val _ (by have := x.hBounds; simp at this ⊢; omega))

theorem flatMap_getD_uniform {α β : Type} (g : α → List β) (n : Nat) (hg : ∀ a, (g a).length = n)
    (a0 : α) (d : β) : ∀ (l : List α) (i : Nat), i < l.length * n →
      (l.flatMap g).getD i d = (g (l.getD (i / n) a0)).getD (i % n) d := by
  intro l
  induction l with
  | nil => intro i h; simp at h
  | cons a l ih =>
    intro i h
    rw [List.flatMap_cons]
    have hn : 0 < n := by rcases Nat.eq_zero_or_pos n with h0 | h0 <;> [simp [h0] at h; exact h0]
    by_cases hi : i < n
    · rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [hg]; exact hi),
        ← List.getD_eq_getElem?_getD, Nat.div_eq_of_lt hi, Nat.mod_eq_of_lt hi]; rfl
    · rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by rw [hg]; omega), hg,
        ← List.getD_eq_getElem?_getD, ih (i - n) (by simp at h; rw [Nat.succ_mul] at h; omega)]
      have e1 : (i - n) / n + 1 = i / n := by
        rw [← Nat.add_div_right _ hn, Nat.sub_add_cancel (by omega)]
      have e2 : (i - n) % n = i % n := by
        conv_rhs => rw [← Nat.sub_add_cancel (show n ≤ i by omega), Nat.add_mod_right]
      rw [e2, ← e1]; rfl

theorem readVals_getD (L : List U8) (start : Nat) (xs : List U8) (j c : Nat) (hj : j < xs.length)
    (hc : c < 20) :
    (readVals L start xs).getD (j * 20 + c) 0#u8 = L.getD ((start + (xs.getD j 0#u8).val) * 20 + c) 0#u8 := by
  unfold readVals
  rw [flatMap_getD_uniform _ 20 (by simp) 0#u8 0#u8 xs (j * 20 + c) (by nlinarith)]
  rw [show (j * 20 + c) / 20 = j by omega, show (j * 20 + c) % 20 = c by omega]
  rw [List.getD_eq_getElem _ _ (by simpa using hc)]
  simp

/-- The number of read lines in block `b`. -/
def readIn (present : List Bool) (bytes k p b : Nat) : Nat :=
  ((List.range (blockDataN bytes k b + p)).filter (fun q => present.getD (b * (k + p) + q) false)).length

/-- Every read line is the line the encoder wrote. -/
def Honest (P : List U8) (bytes k p : Nat) (lines : List U8) (present : List Bool) : Prop :=
  ∀ i < totalLinesN bytes k p, present.getD i false = true →
    ∀ c < 20, lines.getD (i * 20 + c) 0#u8 = (encLines P bytes k p).getD (i * 20 + c) 0#u8

/-- The polynomial of byte column `c` of block `b`. -/
noncomputable def blockPoly (P : List U8) (bytes k b c : Nat) : List GF8 :=
  Classical.choose (lagrange_is_poly (dpts P k b (blockDataN bytes k b) c))

theorem blockPoly_spec (P : List U8) (bytes k b c : Nat) :
    (blockPoly P bytes k b c).length ≤ blockDataN bytes k b ∧
      ∀ z, lagrange (dpts P k b (blockDataN bytes k b) c) z = horner (blockPoly P bytes k b c) z := by
  have := Classical.choose_spec (lagrange_is_poly (dpts P k b (blockDataN bytes k b) c))
  refine ⟨?_, this.2⟩
  have h1 := this.1
  simpa [dpts, colPts_length, posL, blockPoly] using h1

theorem block_lines_le (bytes k p b : Nat) (hk : 0 < k) (hb : b < blocksN bytes k) :
    b * (k + p) + (blockDataN bytes k b + p) ≤ totalLinesN bytes k p := by
  have h := sum_blockLines bytes k p hk (b + 1) (by omega)
  rw [List.range_succ, List.map_append, List.sum_append, sum_blockLines _ _ _ hk _ (by omega)] at h
  simp only [List.map_singleton, List.sum_singleton] at h
  have hs := block_start_lt bytes k b hk hb
  have h2 : min ((b + 1) * k) (dataLinesN bytes) + (b + 1) * p ≤ totalLinesN bytes k p := by
    unfold totalLinesN
    have := blocks_cover bytes k hk
    have : (b + 1) * p ≤ blocksN bytes k * p := Nat.mul_le_mul_right _ (by omega)
    omega
  have : min (b * k) (dataLinesN bytes) = b * k := by omega
  rw [Nat.mul_add]; omega

theorem rowsL_eq (P : List U8) (bytes k b : Nat) (hkb : blockDataN bytes k b ≤ 256) :
    rowsOf (blockDataN bytes k b) (fun q c => fromGF (horner (blockPoly P bytes k b c) (toGF (posU8 q)))) =
      rowsL P k b (blockDataN bytes k b) := by
  apply List.ext_getElem
  · rw [rowsOf_length]; simp [rowsL]
  intro i h1 h2
  have hi : i < blockDataN bytes k b * 20 := by simpa [rowsL] using h2
  rw [← List.getD_eq_getElem (d := 0#u8), ← List.getD_eq_getElem (d := 0#u8)]
  have hq : i / 20 < blockDataN bytes k b := by omega
  rw [show i = i / 20 * 20 + i % 20 by omega, rowsOf_getD _ _ _ _ hq (by omega)]
  rw [← (blockPoly_spec P bytes k b (i % 20)).2]
  have := encVal_data P bytes k b (i / 20) (i % 20) hq hkb (by omega)
  unfold encVal at this
  rw [this]
  simp only [rowsL, List.getD_eq_getElem?_getD, List.getElem?_map,
    List.getElem?_range (show i / 20 * 20 + i % 20 < blockDataN bytes k b * 20 by omega)]
  simp

theorem decode_one_complete (P : List U8) (lines : Slice U8) (present : Slice Bool) (bytes k p b : Usize)
    (out : alloc.vec.Vec U8) (corrected : alloc.vec.Vec Usize)
    (hP : P.length = bytes.val) (hk : 0 < k.val) (hkp : k.val + p.val ≤ 255)
    (hb : b.val < blocksN bytes.val k.val) (hsz : 256 * (bytes.val + 20) ≤ Usize.max)
    (hlines : lines.length = totalLinesN bytes.val k.val p.val * 20)
    (hpres : present.length = totalLinesN bytes.val k.val p.val)
    (hhon : Honest P bytes.val k.val p.val lines.val present.val)
    (henough : blockDataN bytes.val k.val b.val ≤ readIn present.val bytes.val k.val p.val b.val)
    (hout : out.val.length + blockDataN bytes.val k.val b.val * 20 ≤ Usize.max) :
    keyshare_core.fec.decode_one lines present bytes k p b out corrected ⦃ r =>
      r.1 = .Ok () ∧ r.2.1.val = out.val ++ rowsL P k.val b.val (blockDataN bytes.val k.val b.val) ∧
        r.2.2 = corrected ⦄ := by
  unfold keyshare_core.fec.decode_one
  have htot := total_lines_bound bytes.val k.val p.val hk (by omega)
  have hbl := block_lines_le bytes.val k.val p.val b.val hk hb
  step with block_data_spec bytes k b (by omega) hk hb as ⟨kb, hkb⟩
  have hkbk : kb.val ≤ k.val := by rw [hkb]; unfold blockDataN; omega
  step as ⟨i, hi⟩
  step as ⟨start, hstart⟩
  rw [hi] at hstart
  step as ⟨i1, hi1⟩
  step with read_positions_loop_spec present start i1 (alloc.vec.Vec.new U8) 0#usize (by simp)
    (by omega) (by rw [hstart, hi1, hpres, hkb]; exact hbl) (by simp) as ⟨xs, hxs⟩
  have hxsl : xs.val.length = readIn present.val bytes.val k.val p.val b.val := by
    rw [hxs, readPos, readIn, hstart, hi1, hkb]; simp
  have hnlt : ¬ (alloc.vec.Vec.len xs < kb) := by
    have : kb.val ≤ (alloc.vec.Vec.len xs).val := by simp; rw [hxsl, hkb]; exact henough
    scalar_tac
  simp only [hnlt, ite_false]
  have hxsb : ∀ x ∈ (alloc.vec.Vec.deref xs).val, (start.val + x.val) * 20 + 20 ≤ lines.length := by
    intro x hx
    rw [deref_val, hxs] at hx
    obtain ⟨q, hq, rfl⟩ := List.mem_map.mp hx
    simp only [List.mem_filter, List.mem_range] at hq
    rw [posU8_val _ (by omega), hlines, hstart]
    have : b.val * (k.val + p.val) + q + 1 ≤ totalLinesN bytes.val k.val p.val := by
      rw [hi1, hkb] at hq; omega
    have := Nat.mul_le_mul_right 20 this
    rw [Nat.add_mul] at this; omega
  step with read_lines_loop_spec lines start (alloc.vec.Vec.deref xs) (alloc.vec.Vec.new U8)
    0#usize (by simp) hxsb (by
      simp [Slice.length, deref_val, hxsl]
      have : readIn present.val bytes.val k.val p.val b.val ≤ blockDataN bytes.val k.val b.val + p.val := by
        unfold readIn; exact le_trans (List.length_filter_le _ _) (by simp)
      have : blockDataN bytes.val k.val b.val + p.val ≤ 255 := by unfold blockDataN; omega
      omega) as ⟨ys, hys⟩
  have hys' : ys.val = readVals lines.val start.val xs.val := by rw [hys]; simp [deref_val]
  -- The read lines are on the block polynomials.
  have hon : ∀ j < (alloc.vec.Vec.deref xs).length, ∀ c < 20,
      horner (blockPoly P bytes.val k.val b.val c) ((gfList (alloc.vec.Vec.deref xs).val).getD j 0) =
        (gfList (alloc.vec.Vec.deref ys).val).getD (j * 20 + c) 0 := by
    intro j hj c hc
    have hj' : j < xs.val.length := by simpa [Slice.length, deref_val] using hj
    rw [deref_val, deref_val, hys', gfList_getD_any, gfList_getD_any,
      readVals_getD _ _ _ _ _ hj' hc]
    obtain ⟨hql, hpr⟩ := readPos_val present.val start.val i1.val j (by rw [← hxs]; exact hj') (by omega)
    rw [← hxs] at hql hpr
    set x := xs.val.getD j 0#u8 with hxdef
    have hline : start.val + x.val < totalLinesN bytes.val k.val p.val := by
      rw [hi1, hkb] at hql; rw [hstart]; omega
    rw [hhon _ hline hpr c hc, hstart, show b.val * (k.val + p.val) + x.val = b.val * (k.val + p.val) + x.val from rfl,
      encLines_getD P bytes.val k.val p.val b.val x.val c hk hb (by rw [hi1, hkb] at hql; exact hql) hc]
    unfold encVal
    rw [toGF_fromGF, (blockPoly_spec P bytes.val k.val b.val c).2, posU8_self]
  step with decode_block_complete (alloc.vec.Vec.deref xs) (alloc.vec.Vec.deref ys) kb b start out
    corrected (blockPoly P bytes.val k.val b.val)
    (by rw [deref_val, hxs]; exact readPos_nodup _ _ _ (by omega))
    (by simp [Slice.length, deref_val, hxsl]; rw [hkb]; exact henough)
    (by omega)
    (by simp [Slice.length, deref_val, hys', readVals, List.length_flatMap, List.sum_replicate])
    (fun c _ => by rw [hkb]; exact (blockPoly_spec P bytes.val k.val b.val c).1)
    hon (by rw [hkb]; exact hout) as ⟨st, o1, c1, hst, ho1, hc1⟩
  simp only [lift, alloc.vec.Vec.deref_mut]
  step with sharing_wipe_spec
  refine ⟨hst, ?_, hc1⟩
  rw [ho1, hkb, rowsL_eq P bytes.val k.val b.val (by unfold blockDataN; omega)]

theorem allRows (P : List U8) (bytes k : Nat) (hk : 0 < k) : ∀ b, b ≤ blocksN bytes k →
    (List.range' 0 b).flatMap (fun b' => rowsL P k b' (blockDataN bytes k b')) =
      (List.range (min (b * k) (dataLinesN bytes) * 20)).map (fun i => P.getD i 0#u8) := by
  intro b
  induction b with
  | zero => intro; simp
  | succ b ih =>
    intro hb
    have hs := block_start_lt bytes k b hk (by omega)
    rw [List.range'_concat, List.flatMap_append, ih (by omega), List.flatMap_singleton]
    have e : min ((b + 1) * k) (dataLinesN bytes) * 20 =
        min (b * k) (dataLinesN bytes) * 20 + blockDataN bytes k b * 20 := by
      unfold blockDataN; rw [Nat.add_mul, Nat.one_mul]; omega
    rw [e, List.range_add, List.map_append, List.map_map]
    simp only [Nat.zero_add, Nat.one_mul]
    congr 1
    unfold rowsL
    apply List.map_congr_left
    intro i _
    simp only [Function.comp]
    rw [show min (b * k) (dataLinesN bytes) = b * k by omega]

theorem decode_loop0_complete (P : List U8) (lines : Slice U8) (present : Slice Bool)
    (bytes k p : Usize) (out : alloc.vec.Vec U8) (corrected : alloc.vec.Vec Usize) (nb b : Usize)
    (hP : P.length = bytes.val) (hk : 0 < k.val) (hkp : k.val + p.val ≤ 255)
    (hnb : nb.val = blocksN bytes.val k.val) (hb : b.val ≤ nb.val)
    (hsz : 256 * (bytes.val + 20) ≤ Usize.max)
    (hlines : lines.length = totalLinesN bytes.val k.val p.val * 20)
    (hpres : present.length = totalLinesN bytes.val k.val p.val)
    (hhon : Honest P bytes.val k.val p.val lines.val present.val)
    (henough : ∀ b' < blocksN bytes.val k.val,
      blockDataN bytes.val k.val b' ≤ readIn present.val bytes.val k.val p.val b')
    (hout : out.val = (List.range' 0 b.val).flatMap (fun b' => rowsL P k.val b' (blockDataN bytes.val k.val b'))) :
    keyshare_core.fec.decode_loop0 lines present bytes k p out corrected nb (.Ok ()) b ⦃ r =>
      r.2.2 = .Ok () ∧ r.1.val = (List.range (dataLinesN bytes.val * 20)).map (fun i => P.getD i 0#u8) ∧
        r.2.1 = corrected ⦄ := by
  unfold keyshare_core.fec.decode_loop0
  if h : b < nb then
    simp only [h, ite_true]
    have hbn : b.val < blocksN bytes.val k.val := by scalar_tac
    have hol : out.val.length = min (b.val * k.val) (dataLinesN bytes.val) * 20 := by
      rw [hout, allRows P bytes.val k.val hk b.val (by omega)]; simp
    have hd := dataLinesN_le bytes.val
    have hkbk : blockDataN bytes.val k.val b.val ≤ 255 := by unfold blockDataN; omega
    obtain ⟨⟨st, o1, c1⟩, hres, hst, ho1, hc1⟩ := spec_ok (decode_one_complete P lines present bytes
      k p b out corrected hP hk hkp hbn hsz hlines hpres hhon (henough b.val hbn) (by rw [hol]; omega))
    simp only at hst ho1 hc1
    rw [hst, hc1] at hres
    simp only [hres, Aeneas.Std.bind_ok]
    step as ⟨b1, hb1⟩
    step with decode_loop0_complete P lines present bytes k p o1 corrected nb b1 hP hk hkp hnb
      (by omega) hsz hlines hpres hhon henough
      (by rw [ho1, hout, hb1, List.range'_concat, List.flatMap_append, List.flatMap_singleton]
          simp only [Nat.zero_add, Nat.one_mul]) as ⟨r, hA, hB, hC⟩
    exact ⟨hA, hB, hC⟩
  else
    simp only [h, ite_false, WP.spec_ok]
    have : b.val = nb.val := by scalar_tac
    simp only [true_and, and_true]
    rw [hout, allRows P bytes.val k.val hk b.val (by omega), this, hnb,
      show min (blocksN bytes.val k.val * k.val) (dataLinesN bytes.val) = dataLinesN bytes.val by
        have := blocks_cover bytes.val k.val hk; omega]
termination_by nb.val - b.val
decreasing_by all_goals scalar_tac

theorem copy_loop_spec (bytes : Usize) (out payload : alloc.vec.Vec U8) (i : Usize)
    (hb : bytes.val ≤ out.val.length) (hi : i.val ≤ bytes.val) (hpl : payload.val.length = i.val) :
    keyshare_core.fec.decode_loop1 bytes out payload i ⦃ r =>
      r.val = payload.val ++ (List.range' i.val (bytes.val - i.val)).map (fun j => out.val.getD j 0#u8) ⦄ := by
  unfold keyshare_core.fec.decode_loop1
  if h : i < bytes then
    simp only [h, ite_true]
    have hib : i.val < bytes.val := by scalar_tac
    have hop : out.val.length ≤ Usize.max := by scalar_tac
    step as ⟨a, ha⟩
    have : payload.val.length < Usize.max := by omega
    step as ⟨p1, hp1⟩
    step as ⟨i1, hi1⟩
    step with copy_loop_spec bytes out p1 i1 hb (by omega) (by rw [hp1]; simp; omega) as ⟨r, hr⟩
    rw [hr, hp1, hi1, show bytes.val - i.val = (bytes.val - (i.val + 1)) + 1 by omega, List.range'_succ]
    simp only [List.map_cons, List.append_assoc, List.cons_append, List.nil_append]
    congr 2
    rw [ha, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]; rfl
  else
    simp only [h, ite_false, WP.spec_ok]
    have : bytes.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by bytes.val - i.val
decreasing_by all_goals scalar_tac

/-- **Decoding with erasures.** If every read line is the encoder's and each
block has at least as many read lines as data lines, `decode` returns the
payload and reports no corrections. -/
theorem decode_complete (P : List U8) (lines : Slice U8) (present : Slice Bool) (bytes k p : Usize)
    (hP : P.length = bytes.val) (hlay : 0 < bytes.val ∧ 0 < k.val ∧ k.val + p.val ≤ 255)
    (hsz : 256 * (bytes.val + 20) ≤ Usize.max)
    (hlines : lines.length = totalLinesN bytes.val k.val p.val * 20)
    (hpres : present.length = totalLinesN bytes.val k.val p.val)
    (hhon : Honest P bytes.val k.val p.val lines.val present.val)
    (henough : ∀ b < blocksN bytes.val k.val,
      blockDataN bytes.val k.val b ≤ readIn present.val bytes.val k.val p.val b) :
    keyshare_core.fec.decode lines present bytes k p ⦃ r =>
      ∃ d, r = .Ok d ∧ d.payload.val = P ∧ d.corrected.val = [] ⦄ := by
  unfold keyshare_core.fec.decode
  have h20 := LINE_BYTES_val
  obtain ⟨hb0, hk, hkp⟩ := hlay
  step with layout_ok_spec bytes k p as ⟨ok, hok⟩
  have : ok = true := hok.mpr ⟨hb0, hk, by omega, by omega⟩
  simp only [this, ite_true]
  step with total_lines_spec bytes k p hsz hk (by omega) as ⟨total, htotal⟩
  have h1 : ¬ (Slice.len present != total) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; simp; rw [htotal]; exact hpres
  simp only [h1, Bool.false_eq_true, ite_false]
  have hll : lines.val.length = totalLinesN bytes.val k.val p.val * 20 := by
    simpa [Slice.length] using hlines
  step as ⟨i2, hi2⟩
  rw [h20] at hi2
  have h2 : ¬ (i2 != total) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; rw [hi2, htotal]; simp; rw [hll]; simp
  simp only [h2, Bool.false_eq_true, ite_false]
  step as ⟨i4, hi4⟩
  rw [h20] at hi4
  have h3 : ¬ (i4 != 0#usize) = true := by
    simp only [bne_iff_ne, ne_eq, Decidable.not_not]
    apply UScalar.eq_of_val_eq; rw [hi4]; simp; rw [hll]; simp
  simp only [h3, Bool.false_eq_true, ite_false]
  step with blocks_spec bytes k (by omega) hk as ⟨nb, hnb⟩
  obtain ⟨⟨out, cor, st⟩, hres, hst, hout, hcor⟩ := spec_ok (decode_loop0_complete P lines present
    bytes k p (alloc.vec.Vec.new U8) (alloc.vec.Vec.new Usize) nb 0#usize hP hk hkp hnb (by simp)
    hsz hlines hpres hhon henough (by simp))
  simp only at hst hout hcor
  rw [hres, Aeneas.Std.bind_ok]
  simp only [hst]
  have hD := dataLinesN_bytes bytes.val
  have hol : out.val.length = dataLinesN bytes.val * 20 := by rw [hout]; simp
  step with copy_loop_spec bytes out (alloc.vec.Vec.new U8) 0#usize (by omega) (by simp) (by simp)
    as ⟨pl, hpl⟩
  simp only [lift, alloc.vec.Vec.deref_mut]
  step with sharing_wipe_spec
  refine ⟨_, rfl, ?_, by rw [hcor]; rfl⟩
  have hpl' : pl.val = (List.range bytes.val).map (fun j => out.val.getD j 0#u8) := by
    rw [hpl]; simp [alloc.vec.Vec.new, List.range_eq_range']
  rw [hpl']
  apply List.ext_getElem
  · simp [hP]
  intro j h1 h2
  have hj : j < bytes.val := by simpa using h1
  simp only [List.getElem_map, List.getElem_range]
  rw [hout, List.getD_eq_getElem _ _ (by simp; omega)]
  simp only [List.getElem_map, List.getElem_range]
  rw [List.getD_eq_getElem _ _ (by omega)]

end KeyshareCode
