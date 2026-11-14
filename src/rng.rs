//! Randomness from the operating system.
//!
//! keyshare reads `/dev/urandom` directly instead of depending on a crate. On
//! the Unix systems keyshare targets (Linux, macOS, the BSDs) it is the kernel
//! CSPRNG and doesn't block once the system has booted.

use crate::error::Result;

/// A source of random bytes. Tests substitute a deterministic one.
pub trait Random {
    /// Fills `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// The operating system's CSPRNG.
pub struct OsRandom;

#[cfg(unix)]
impl Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")?.read_exact(buf)?;
        Ok(())
    }
}

#[cfg(not(unix))]
compile_error!("keyshare reads randomness from /dev/urandom and supports only Unix-like systems");
