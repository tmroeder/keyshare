/-
  A plain Lean model of keyshare's GF(2^8) arithmetic (polynomial 0x11d),
  written exactly like `keyshare_core::gf`. This library is compiled to native
  code (`precompileModules`) so that `native_decide` checks over all bytes are
  fast.
-/

/-- Multiplication in GF(2^8) mod x^8 + x^4 + x^3 + x^2 + 1, as in `gf::mul`. -/
def mulSpec (a b : UInt8) : UInt8 := Id.run do
  let mut a := a; let mut b := b; let mut p : UInt8 := 0
  for _ in [0:8] do
    p := p ^^^ ((0 - (b &&& 1)) &&& a)
    let hi := a >>> 7
    a := (a <<< 1) ^^^ ((0 - hi) &&& 0x1d)
    b := b >>> 1
  return p

/-- Inverse as `a^254`, as in `gf::inv`. -/
def invSpec (a : UInt8) : UInt8 := Id.run do
  let mut sq := mulSpec a a
  let mut r := sq
  for _ in [0:6] do
    sq := mulSpec sq sq
    r := mulSpec r sq
  return r
