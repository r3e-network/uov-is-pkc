//! Compare verification APIs for authentic, mutated and arbitrary wire values.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uov_is_pkc::ffi::{UOV_IS_PKC_INVALID_SIGNATURE, UOV_IS_PKC_OK, uov_is_pkc_verify};
use uov_is_pkc::params::*;
use uov_is_pkc::{PublicKey, Signature, hash, publicmap, sign, verify, verify_expanded};

static SAMPLE: OnceLock<(PublicKey, Signature)> = OnceLock::new();
const MESSAGE: [u8; 32] = [0x37; 32];

fuzz_target!(|data: &[u8]| {
    let (sample_key, sample_sig) = SAMPLE.get_or_init(|| {
        let (pk, sk) = uov_is_pkc::keypair_from_seed(&[0x5a; SK_SEED_BYTES]);
        let sig = sign(&sk, &MESSAGE, &[0x79; SALT_BYTES]).unwrap();
        (pk, sig)
    });

    let parsed_key = PublicKey::from_bytes(data.to_vec());
    assert_eq!(parsed_key.is_ok(), data.len() == PUBLIC_KEY_BYTES);
    assert_eq!(
        Signature::from_bytes(data.to_vec()).is_ok(),
        data.len() == SIGNATURE_BYTES
    );
    let expected = if data.len() == EXPANDED_PUBLIC_KEY_BYTES {
        let (w, salt) = sample_sig.as_bytes().split_at(N_BYTE);
        let mut digest = [0; M_BYTE];
        hash::hash_into(&[&MESSAGE, salt], &mut digest);
        publicmap::evaluate(data, w) == digest
    } else {
        false
    };
    assert_eq!(verify_expanded(data, &MESSAGE, sample_sig), expected);

    // Short inputs are masks over a valid signature. A zero mask is a positive
    // control on every run. Full-width masks can reach every possible signature.
    let mut bytes = sample_sig.as_bytes().to_vec();
    for (byte, mask) in bytes.iter_mut().zip(data) {
        *byte ^= mask;
    }
    let signature = Signature::from_bytes(bytes).unwrap();
    let message = data.get(SIGNATURE_BYTES..).unwrap_or(&MESSAGE);
    let key = parsed_key.as_ref().unwrap_or(sample_key);
    let valid = verify(key, message, &signature);
    assert_eq!(valid, verify_expanded(&key.expand(), message, &signature));
    let code = unsafe {
        uov_is_pkc_verify(
            message.as_ptr(),
            message.len(),
            key.as_bytes().as_ptr(),
            PUBLIC_KEY_BYTES,
            signature.as_bytes().as_ptr(),
            SIGNATURE_BYTES,
        )
    };
    assert_eq!(
        code,
        if valid {
            UOV_IS_PKC_OK
        } else {
            UOV_IS_PKC_INVALID_SIGNATURE
        }
    );
    match data {
        [] | [0] => assert!(valid),
        [1] => assert!(!valid),
        _ => {}
    }
});
