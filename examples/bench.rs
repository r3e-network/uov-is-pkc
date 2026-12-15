//! Throughput benchmark for the four operations a caller actually pays for.
//!
//! Run with `cargo run --release --example bench`. Every measurement is a median of several
//! batches so a single scheduler hiccup does not become the reported number, and the checksum
//! printed at the end stops the optimiser from deleting the work being timed.

use std::time::Instant;

use uov_is_pkc::keys::keypair_from_seed;
use uov_is_pkc::params::{EXPANDED_PUBLIC_KEY_BYTES, N_BYTE, SK_SEED_BYTES};
use uov_is_pkc::publicmap;
use uov_is_pkc::{SALT_BYTES, sign, verify, verify_expanded};

/// Runs `body` `rounds` times, `reps` repetitions per round, and returns the median round time.
fn measure(rounds: usize, reps: usize, mut body: impl FnMut()) -> f64 {
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        for _ in 0..reps {
            body();
        }
        samples.push(start.elapsed().as_secs_f64() / reps as f64);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[samples.len() / 2]
}

fn report(name: &str, seconds: f64, checksum: u64) {
    let per_second = 1.0 / seconds;
    println!(
        "{name:<28} {:>10.3} us/op  {per_second:>10.1} ops/s  (checksum {checksum:016x})",
        seconds * 1e6
    );
}

fn main() {
    let seed = [0x5au8; SK_SEED_BYTES];
    let message = b"the quick brown fox jumps over the lazy dog";
    let salt = [0x24u8; SALT_BYTES];

    // Key generation.
    let mut checksum = 0u64;
    let keygen = measure(5, 3, || {
        let (pk, sk) = keypair_from_seed(&seed);
        checksum = checksum.wrapping_add(pk.as_bytes()[0] as u64);
        checksum = checksum.wrapping_add(sk.as_bytes()[0] as u64);
    });
    report("keypair_from_seed", keygen, checksum);

    let (pk, sk) = keypair_from_seed(&seed);

    // Public-key expansion: the AES-128-CTR keystream every verification starts with.
    let mut expand_sum = 0u64;
    let expand = measure(5, 20, || {
        let expanded = pk.expand();
        expand_sum = expand_sum.wrapping_add(expanded[EXPANDED_PUBLIC_KEY_BYTES - 1] as u64);
    });
    report("PublicKey::expand", expand, expand_sum);

    let expanded = pk.expand();
    let signature = sign(&sk, message, &salt).expect("signing succeeds");
    let w = &signature.as_bytes()[..N_BYTE];

    // The public map alone, without expansion or hashing: the arithmetic core of verification.
    let mut map_sum = 0u64;
    let map = measure(5, 200, || {
        let z = publicmap::evaluate(&expanded, w);
        map_sum = map_sum.wrapping_add(z[0] as u64);
    });
    report("publicmap::evaluate", map, map_sum);

    // Signing.
    let mut sign_sum = 0u64;
    let signing = measure(5, 20, || {
        let signed = sign(&sk, message, &salt).expect("signing succeeds");
        sign_sum = sign_sum.wrapping_add(signed.as_bytes()[0] as u64);
    });
    report("sign", signing, sign_sum);

    // End-to-end verification, expansion included.
    let mut verify_sum = 0u64;
    let verification = measure(5, 50, || {
        let ok = verify(&pk, message, &signature);
        verify_sum = verify_sum.wrapping_add(ok as u64);
    });
    report("verify (end to end)", verification, verify_sum);

    // Verification with the key already expanded: what a batch verifier pays per signature.
    let mut amortised_sum = 0u64;
    let amortised = measure(5, 200, || {
        let ok = verify_expanded(&expanded, message, &signature);
        amortised_sum = amortised_sum.wrapping_add(ok as u64);
    });
    report("verify_expanded", amortised, amortised_sum);

    println!();
    println!(
        "one-shot verification is {:.1}x the amortised one: it regenerates the public map \
         from the seed on every call",
        verification / amortised
    );
}
