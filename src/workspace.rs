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

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::ManuallyDrop;
    use std::ptr;

    #[test]
    fn new_is_zeroed_and_exposes_mutable_bytes() {
        let mut workspace = Wiped::<16>::new();
        assert_eq!(&workspace[..], &[0u8; 16]);
        workspace.copy_from_slice(&[0x5a; 16]);
        assert_eq!(&workspace[..], &[0x5a; 16]);
    }

    #[test]
    fn drop_zeroizes_the_workspace() {
        let mut workspace = Box::new(ManuallyDrop::new(Wiped::<32>::new()));
        workspace.copy_from_slice(&[0xa5; 32]);
        let pointer: *mut Wiped<32> = &mut **workspace;
        // SAFETY: the box keeps the allocation live, the value is dropped exactly once, and only
        // the initialized bytes left by the wipe are read before the box frees the allocation.
        unsafe { ptr::drop_in_place(pointer) };
        let bytes = unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), 32) };
        assert!(bytes.iter().all(|&byte| byte == 0));
    }
}
