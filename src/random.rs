//! Random bytes for secrets, straight from the operating system.

use rand::{rngs::SysRng, TryRng};

/// Panics if the operating system has no randomness: continuing with a predictable secret would be worse.
pub(crate) fn fill(bytes: &mut [u8]) {
    SysRng.try_fill_bytes(bytes).expect("the operating system provides random bytes");
}
