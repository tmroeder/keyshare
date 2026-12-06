/-
  A plain Lean model of keyshare's GF(2^10) arithmetic (polynomial 0x409,
  x^10 + x^3 + 1), written exactly like `keyshare_core::gf10`, and Boolean
  checks over all field elements. Compiled to native code
  (`precompileModules`) so that the `native_decide` checks in
  `GFCheck/Field10.lean` are fast. A direct check of associativity or
  distributivity would need 1024^3 cases; instead the checks are over pairs
  (a log/exp table for associativity, linearity in the second argument for
  distributivity), and `GFCheck/Field10.lean` derives the laws from them.
-/

/-- The multiplication loop of `gf10::mul`, on already masked inputs. -/
def mulCore10 (a b : UInt16) : UInt16 := Id.run do
  let mut a := a; let mut b := b; let mut p : UInt16 := 0
  for _ in [0:10] do
    p := p ^^^ ((0 - (b &&& 1)) &&& a)
    let hi := (a >>> 9) &&& 1
    a := ((a <<< 1) &&& 1023) ^^^ ((0 - hi) &&& 9)
    b := b >>> 1
  return p

/-- Multiplication in GF(2^10), as in `gf10::mul` (inputs masked to 10 bits). -/
def mulSpec10 (a b : UInt16) : UInt16 := mulCore10 (a &&& 1023) (b &&& 1023)

/-- Inverse as `a^1022`, as in `gf10::inv`. -/
def invSpec10 (a : UInt16) : UInt16 := Id.run do
  let mut sq := mulSpec10 a a
  let mut r := sq
  for _ in [0:8] do
    sq := mulSpec10 sq sq
    r := mulSpec10 r sq
  return r

/-- `p a` for every `a < 1024`. -/
def all10 (p : UInt16 → Bool) : Bool := (List.range 1024).all fun a => p a.toUInt16

/-- `x^i` for `i < 1023` (x = 2 generates the nonzero elements). -/
def expTable : Array UInt16 :=
  ((List.range 1023).foldl (fun (acc : Array UInt16 × UInt16) _ =>
    (acc.1.push acc.2, mulSpec10 acc.2 2)) (#[], 1)).1

/-- The discrete logarithm of each nonzero element. -/
def logTable : Array Nat :=
  (List.range 1023).foldl (fun t i => t.set! (expTable[i]!).toNat i) (Array.replicate 1024 0)

def expF (i : Nat) : UInt16 := expTable[i % 1023]!
def logF (a : UInt16) : Nat := logTable[a.toNat]!

/-- `a * (2^i)` added up over the set bits `i < n` of `b`. -/
def linAux (a b : UInt16) : Nat → UInt16
  | 0 => 0
  | i + 1 => linAux a b i ^^^
      (if (b >>> i.toUInt16) &&& 1 == 1 then mulSpec10 a ((1 : UInt16) <<< i.toUInt16) else 0)

def bit (b : UInt16) (i : Nat) : UInt16 := (b >>> i.toUInt16) &&& 1

def checkComm10 : Bool := all10 fun a => all10 fun b => mulSpec10 a b == mulSpec10 b a
def checkRange10 : Bool := all10 fun a => all10 fun b => mulSpec10 a b < 1024
def checkUnary10 : Bool := all10 fun a =>
  mulSpec10 a 1 == a && mulSpec10 a 0 == 0 && invSpec10 a < 1024 &&
    invSpec10 (invSpec10 a) == a && (a == 0 || mulSpec10 a (invSpec10 a) == 1)
def checkLog10 : Bool := all10 fun a => all10 fun b =>
  a == 0 || b == 0 || mulSpec10 a b == expF ((logF a + logF b) % 1023)
def checkExp10 : Bool := (List.range 1023).all fun i =>
  logF (expF i) == i && expF i != 0 && expF i < 1024
def checkLin10 : Bool := all10 fun a => all10 fun b => mulSpec10 a b == linAux a b 10
def checkBits10 : Bool := all10 fun b => all10 fun c => (List.range 10).all fun i =>
  bit (b ^^^ c) i == (bit b i ^^^ bit c i) && (bit b i == 0 || bit b i == 1)
