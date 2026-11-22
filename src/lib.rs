//! keyshare: encrypt a file and split its key into shares, with error
//! correction for printed copies.
//!
//! * [`container`] — AES-256-CTR + HMAC-SHA512 (encrypt-then-MAC) under fresh
//!   key material.
//! * [`sharing`] — XOR (n-of-n) and byte-wise Shamir (t-of-n) sharing of that
//!   key material, with correction of corrupted shares.
//! * [`armor`] — the printable line format with per-line checksums and
//!   Reed–Solomon parity lines.
//! * [`gocompat`] — reading files from the Go version of keyshare.

#![forbid(unsafe_code)]
// Column-wise loops over byte matrices read better with explicit indices.
#![allow(clippy::needless_range_loop)]

pub mod armor;
pub mod base32;
pub mod base64;
pub mod cli;
pub mod container;
pub mod crypto;
pub mod error;
pub mod gocompat;
pub mod print;
pub mod recover;
pub mod rng;
pub mod sharing;
pub mod spec;

pub use error::{Error, Result};
pub use keyshare_core::{gf, poly};
