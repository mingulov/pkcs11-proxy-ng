//! Seed gate for the `fuzz_mechanism_ffi` harness.
//!
//! A replay without a crash does not show that a seed reaches the native
//! conversion, so each seed must decode, validate, and give the provider a
//! parameter, or be refused where that is the point of the seed.

use pkcs11_proxy_ng_backend::ffi::fuzz_support::{
    exercise_mechanism_to_ffi, fuzz_validate_mechanism,
};
use pkcs11_proxy_ng_proto::pkcs11_proxy_ng::v1 as proto;
use pkcs11_proxy_ng_types::{CkMechanism, CkRv};
use prost::Message;

fn decode(seed: &[u8]) -> CkMechanism {
    let wire = proto::Mechanism::decode(seed).expect("seed must be a protobuf Mechanism");
    CkMechanism::try_from(&wire).expect("seed must convert")
}

macro_rules! seed {
    ($name:literal) => {
        (
            $name,
            include_bytes!(concat!("../../../fuzz/seeds/fuzz_mechanism_ffi/", $name)).as_slice(),
        )
    };
}

#[test]
fn every_seed_gives_the_provider_a_parameter() {
    for (name, seed) in [
        seed!("cms-nested"),
        seed!("gcm-generated-iv"),
        seed!("kip-nested"),
        seed!("otp-array"),
        seed!("pbe-output-iv"),
        seed!("skipjack-private-wrap"),
        seed!("sp800-108-derived-keys"),
        seed!("tls-prf-output"),
        seed!("tls12-key-material"),
    ] {
        let mechanism = decode(seed);
        let validated =
            fuzz_validate_mechanism(&mechanism).unwrap_or_else(|rv| panic!("{name}: {rv}"));
        assert_eq!(exercise_mechanism_to_ffi(&validated), Ok(true), "{name}");
    }
}

/// These once let a provider read past the end of a buffer.
#[test]
fn a_length_beyond_its_buffer_does_not_reach_the_provider() {
    for (name, seed) in [
        seed!("kea-random-b-too-short"),
        seed!("skipjack-base-g-too-short"),
        seed!("skipjack-password-too-long"),
    ] {
        let mechanism = decode(seed);
        let validated =
            fuzz_validate_mechanism(&mechanism).unwrap_or_else(|rv| panic!("{name}: {rv}"));
        let result = exercise_mechanism_to_ffi(&validated);
        assert_eq!(result, Err(CkRv::MECHANISM_PARAM_INVALID), "{name}");
    }
}
