//! The algorithmic core of keyshare, with no dependencies.
//!
//! Everything here is pure computation on bytes:
//!
//! * [`gf`]: arithmetic in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
//! * [`poly`]: polynomial evaluation, Lagrange interpolation and
//!   Berlekamp–Welch decoding over GF(2^8).
//! * [`gf10`], [`poly10`] and [`linecode`]: the same over GF(2^10)
//!   (x^10 + x^3 + 1), for the code within each printed line.
//! * [`shamir`] and [`xor`]: the arithmetic of the two sharing schemes.
//! * [`container`]: the encrypted container, over AES-256 and HMAC-SHA512.
//! * [`fec`]: the Reed–Solomon block code of the printed format.
//! * [`text`]: the printed text format (header, numbered lines, base32).
//! * [`sharing`]: splitting a secret into shares and combining them, in the
//!   share layout keyshare stores.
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
    clippy::question_mark,
    clippy::collapsible_match,
    clippy::single_match,
    clippy::manual_unwrap_or,
    clippy::manual_is_multiple_of,
    clippy::vec_init_then_push,
    clippy::manual_range_contains,
    clippy::match_single_binding
)]

extern crate alloc;

pub mod container;
pub mod fec;
pub mod gf;
pub mod gf10;
pub mod linecode;
pub mod poly;
pub mod poly10;
pub mod shamir;
pub mod sharing;
pub mod text;
pub mod xor;
