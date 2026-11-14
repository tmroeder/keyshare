//! The algorithmic core of keyshare, with no dependencies.
//!
//! Everything here is pure computation on bytes:
//!
//! * [`gf`]: arithmetic in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
//! * [`poly`]: polynomial evaluation, Lagrange interpolation and
//!   Berlekamp–Welch decoding over GF(2^8).
//! * [`shamir`] and [`xor`]: the arithmetic of the two sharing schemes.
//!
//! The code is written in the subset of Rust that Aeneas translates to Lean
//! (plain `while` loops and indexing; no closures, iterator chains, trait
//! objects or hash maps), so that proofs can be about this code itself. See
//! `proofs/README.md`.

#![forbid(unsafe_code)]
#![no_std]
// The plain style (index loops, manual swaps, `match` instead of `?`) is
// deliberate: it keeps the code in the subset of Rust that Aeneas translates.
#![allow(
    clippy::manual_swap,
    clippy::needless_range_loop,
    clippy::question_mark
)]

extern crate alloc;

pub mod gf;
pub mod poly;
pub mod shamir;
pub mod xor;
