//! Compares this crate against the intermediates dumped by the pqov reference implementation.
//!
//! ```text
//! cargo run --release --example crosscheck -- <dumpDir>
//! ```
//!
//! Every file name matches the one written by the reference driver. Each check prints the first
//! byte offset at which the two sides disagree, so a divergence is localised to a single transform.

use std::fs;
use std::path::Path;

use uov_is_pkc::keys::{keypair_from_seed, PublicKey, SecretKey, Signature};
use uov_is_pkc::params::{
    O, P1_BYTES, P2_BYTES, PK_SEED_BYTES, PUBLIC_KEY_BYTES, SALT_BYTES, SECRET_KEY_BYTES,
    SIGNATURE_BYTES, SK_SEED_BYTES, V_BYTE,
};
use uov_is_pkc::prng;
use uov_is_pkc::publicmap;
use uov_is_pkc::{sign, verify};

fn read(dir: &Path, name: &str) -> Vec<u8> {
    fs::read(dir.join(name)).unwrap_or_else(|e| panic!("cannot read {name}: {e}"))
}

/// Prints the first differing offset, or a clean comparison.
fn compare(label: &str, ours: &[u8], theirs: &[u8]) {
    if ours.len() != theirs.len() {
        println!(
            "{label}: LENGTH MISMATCH ours={} theirs={}",
            ours.len(),
            theirs.len()
        );
        return;
    }
    match ours.iter().zip(theirs).position(|(a, b)| a != b) {
        None => println!("{label}: identical ({} bytes)", ours.len()),
        Some(at) => println!(
            "{label}: DIFFER at byte {at} (0x{at:x}) ours=0x{:02x} theirs=0x{:02x}",
            ours[at], theirs[at]
        ),
    }
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .expect("usage: crosscheck <dumpDir>");
    let dir = Path::new(&dir);

    let sk_seed = read(dir, "sk_seed.bin");
    let message = read(dir, "message.bin");
    let salt = read(dir, "salt.bin");
    let public_key = read(dir, "public_key.bin");
    let secret_key = read(dir, "secret_key.bin");
    let signature = read(dir, "signature.bin");
    let expanded = read(dir, "expanded_public_key.bin");
    let ref_o = read(dir, "sk_O.bin");
    let ref_p1 = read(dir, "sk_P1.bin");
    let ref_s = read(dir, "sk_S.bin");
    let ref_p3 = read(dir, "cpk_P3.bin");

    assert_eq!(sk_seed.len(), SK_SEED_BYTES);
    assert_eq!(salt.len(), SALT_BYTES);
    assert_eq!(public_key.len(), PUBLIC_KEY_BYTES);
    assert_eq!(secret_key.len(), SECRET_KEY_BYTES);
    assert_eq!(signature.len(), SIGNATURE_BYTES);

    // --- 1. Does our key generation reproduce the reference key pair? ---
    let seed: [u8; SK_SEED_BYTES] = sk_seed.clone().try_into().unwrap();
    let (our_pk, our_sk) = keypair_from_seed(&seed);
    compare("public key", our_pk.as_bytes(), &public_key);
    compare("secret key", our_sk.as_bytes(), &secret_key);

    // --- 2. Localise a divergence inside the secret key's three parts. ---
    let our_o = &our_sk.as_bytes()[SK_SEED_BYTES..SK_SEED_BYTES + V_BYTE * O];
    let our_p1 =
        &our_sk.as_bytes()[SK_SEED_BYTES + V_BYTE * O..SK_SEED_BYTES + V_BYTE * O + P1_BYTES];
    let our_s = &our_sk.as_bytes()[SK_SEED_BYTES + V_BYTE * O + P1_BYTES..];
    compare("  sk.O", our_o, &ref_o);
    compare("  sk.P1", our_p1, &ref_p1);
    compare("  sk.S", our_s, &ref_s);
    compare("  cpk.P3", &our_pk.as_bytes()[PK_SEED_BYTES..], &ref_p3);

    // --- 3. Is the public key merely a copy of the keystream plus P3? ---
    let mut central = vec![0u8; P1_BYTES + P2_BYTES];
    let pk_seed: [u8; PK_SEED_BYTES] = public_key[..PK_SEED_BYTES].try_into().unwrap();
    prng::expand(&pk_seed, &mut central);
    compare(
        "  keystream P1||P2 vs ref P1",
        &central[..P1_BYTES],
        &ref_p1,
    );

    // --- 4. Does our expansion reproduce the reference's expanded key? ---
    let our_expanded = uov_is_pkc::keys::expand_public_key(our_pk.as_bytes());
    compare("expanded public key", &our_expanded, &expanded);

    // --- 5. Does our verifier accept the reference signature? ---
    let pk = PublicKey::from_bytes(public_key.clone()).unwrap();
    let sig = Signature::from_bytes(signature.clone()).unwrap();
    println!(
        "verify(reference signature) = {}",
        verify(&pk, &message, &sig)
    );

    // --- 6. Does our public map agree with the reference's evaluation? ---
    let w = &signature[..80];
    let ours = publicmap::evaluate(&our_expanded, w);
    let theirs = publicmap::evaluate(&expanded, w);
    compare("public map at reference signature", &ours, &theirs);

    // --- 7. Does our signing reproduce the reference signature? ---
    let sk = SecretKey::from_bytes(secret_key.clone()).unwrap();
    let salt_array: [u8; SALT_BYTES] = salt.clone().try_into().unwrap();
    match sign(&sk, &message, &salt_array) {
        Ok(ours) => compare("signature", ours.as_bytes(), &signature),
        Err(e) => println!("signature: our signer failed: {e}"),
    }

    // --- 8. Does our own signature verify? ---
    if let Ok(ours) = sign(&sk, &message, &salt_array) {
        println!("verify(our signature) = {}", verify(&pk, &message, &ours));
    }

    // --- 9. Sanity: our key pair signs and verifies. ---
    let our_own_salt = [0x5au8; SALT_BYTES];
    if let Ok(s) = sign(&our_sk, &message, &our_own_salt) {
        println!(
            "verify(our key pair, our signature) = {}",
            verify(&our_pk, &message, &s)
        );
    }
}
