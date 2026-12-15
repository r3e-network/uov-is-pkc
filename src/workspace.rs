//! A fixed-size secret workspace that is wiped with one bulk fill when it leaves scope.

use std::ops::{Deref, DerefMut};

use zeroize::Zeroize;

/// A stack buffer for secret material whose bytes are zeroized on drop.
///
/// The wipe goes through the slice implementation of `Zeroize`, so the buffer is cleared in one
/// bulk fill with an optimisation barrier rather than one volatile byte store at a time. The drop
/// also runs when a function unwinds.
pub(crate) struct Wiped<const N: usize>([u8; N]);

impl<const N: usize> Wiped<N> {
    pub(crate) const fn new() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Deref for Wiped<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> DerefMut for Wiped<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> Drop for Wiped<N> {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}
