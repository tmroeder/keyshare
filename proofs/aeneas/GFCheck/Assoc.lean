import GFSpec
/-! The field laws of `mulSpec`/`invSpec` (with XOR as addition), checked
exhaustively over all bytes with `native_decide`. -/

theorem mulSpec_comm : ∀ a b : UInt8, mulSpec a b = mulSpec b a := by native_decide
theorem mulSpec_one : ∀ a : UInt8, mulSpec a 1 = a := by native_decide
theorem mulSpec_zero : ∀ a : UInt8, mulSpec a 0 = 0 := by native_decide
theorem mulSpec_inv : ∀ a : UInt8, a ≠ 0 → mulSpec a (invSpec a) = 1 := by native_decide
theorem invSpec_zero : invSpec 0 = 0 := by native_decide
theorem mulSpec_assoc : ∀ a b c : UInt8,
    mulSpec (mulSpec a b) c = mulSpec a (mulSpec b c) := by native_decide
theorem mulSpec_distrib : ∀ a b c : UInt8,
    mulSpec a (b ^^^ c) = mulSpec a b ^^^ mulSpec a c := by native_decide
theorem invSpec_one : invSpec 1 = 1 := by native_decide
theorem invSpec_invSpec : ∀ a : UInt8, invSpec (invSpec a) = a := by native_decide
