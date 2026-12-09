//! The operating system's random number generator.

use getrandom::SysRng;
use hpqc::rand_core::{Rng, UnwrapErr};

/// The system RNG, panicking if the operating system cannot provide
/// randomness (there is nothing sensible to fall back to).
pub type SystemRng = UnwrapErr<SysRng>;

/// Returns the system RNG.
#[must_use]
pub fn system_rng() -> SystemRng {
    UnwrapErr(SysRng)
}

/// Returns `N` random bytes.
#[must_use]
pub fn bytes<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    system_rng().fill_bytes(&mut out);
    out
}
