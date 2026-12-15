//! One-shot verification must not touch the heap.
//!
//! The expanded public map is 412,160 bytes. Materialising it on every verification hands that
//! block to the allocator after each call, and an allocator that cannot hand the same block
//! straight back returns the pages to the operating system and commits them again on the next
//! call — on Windows that round trip cost about three times the arithmetic of the whole
//! verification whenever any other allocation fell between two calls. The evaluator therefore
//! streams the expansion through a fixed stack window instead, and this test holds it to that:
//! it installs an allocator that counts, and asserts that neither the Rust entry point nor the
//! C ABI makes a single allocation.
//!
//! This is its own integration test because a global allocator applies to the whole test binary,
//! and any other test running beside it would allocate on its own threads and be counted here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use uov_is_pkc::ffi::{UOV_IS_PKC_INVALID_SIGNATURE, UOV_IS_PKC_OK, uov_is_pkc_verify};
use uov_is_pkc::{PublicKey, SALT_BYTES, SK_SEED_BYTES, keypair_from_seed, sign, verify};

/// The system allocator, counting every allocation made on any thread.
struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The number of allocations made while `body` runs.
fn allocations_during(body: impl FnOnce()) -> usize {
    let before = ALLOCATIONS.load(Relaxed);
    body();
    ALLOCATIONS.load(Relaxed) - before
}

#[test]
fn one_shot_verification_allocates_nothing_on_either_entry_point() {
    let (public_key, secret_key) = keypair_from_seed(&[0x11u8; SK_SEED_BYTES]);
    let message = b"no heap on this path";
    let salt = [0x24u8; SALT_BYTES];
    let signature = sign(&secret_key, message, &salt).expect("signing succeeds");
    let public_bytes = public_key.as_bytes();
    let signature_bytes = signature.as_bytes();

    // Run each path once before measuring, so anything a library initialises on first use is
    // not charged to the path itself.
    assert!(verify(&public_key, message, &signature));

    let via_rust = allocations_during(|| {
        assert!(verify(&public_key, message, &signature));
        assert!(!verify(&public_key, b"another message", &signature));
    });

    let via_abi = allocations_during(|| {
        for (checked, expected) in [
            (message.as_slice(), UOV_IS_PKC_OK),
            (b"another message".as_slice(), UOV_IS_PKC_INVALID_SIGNATURE),
        ] {
            let code = unsafe {
                uov_is_pkc_verify(
                    checked.as_ptr(),
                    checked.len(),
                    public_bytes.as_ptr(),
                    public_bytes.len(),
                    signature_bytes.as_ptr(),
                    signature_bytes.len(),
                )
            };
            assert_eq!(code, expected);
        }
    });

    assert_eq!(via_rust, 0, "allocations on the Rust path");
    assert_eq!(via_abi, 0, "allocations on the C ABI path");

    // The counter is live: a path that is known to allocate is seen to.
    let expanded = allocations_during(|| {
        let _ = PublicKey::expand(&public_key);
    });
    assert!(expanded > 0);
}
