//! Seed gate for the `fuzz_mechanism_ffi` harness.
//!
//! A replay without a crash does not show that a seed reaches the native
//! conversion, so each seed must decode, validate, and give the provider a
//! parameter. The values that the harness skips are pinned here too.

use pkcs11_proxy_ng_backend::ffi::fuzz_support::{
    exercise_mechanism_to_ffi, fuzz_validate_mechanism, has_known_overlong_length,
};
use pkcs11_proxy_ng_proto::pkcs11_proxy_ng::v1 as proto;
use pkcs11_proxy_ng_types::{CkMechanism, CkMechanismParams, PointerBytes};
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
        let params = mechanism.params.as_ref().expect("seed must carry a parameter");
        assert!(!has_known_overlong_length(params), "{name}: the harness must not skip its seed");
        let validated =
            fuzz_validate_mechanism(&mechanism).unwrap_or_else(|rv| panic!("{name}: {rv}"));
        assert_eq!(exercise_mechanism_to_ffi(&validated), Ok(true), "{name}");
    }
}

#[test]
fn the_harness_skips_only_lengths_beyond_their_buffer() {
    let mut mechanism = decode(seed!("skipjack-private-wrap").1);
    let Some(CkMechanismParams::SkipjackPrivateWrap(params)) = &mut mechanism.params else {
        panic!("expected a SKIPJACK wrap parameter");
    };
    params.password_length = 3; // The password has two bytes.
    let overlong = CkMechanismParams::SkipjackPrivateWrap(params.clone());
    assert!(has_known_overlong_length(&overlong));

    // NULL with a length is the caller's own value: there is no buffer.
    params.password_presence = PointerBytes::Null { declared_len: 3 };
    let null = CkMechanismParams::SkipjackPrivateWrap(params.clone());
    assert!(!has_known_overlong_length(&null));
}
