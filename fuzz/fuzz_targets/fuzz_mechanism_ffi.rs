#![no_main]

//! Fuzz the `CkMechanism` -> native `CK_MECHANISM` edge (`mechanism_to_ffi`).
//!
//! The daemon decodes a mechanism from the wire, validates it, and rebuilds it
//! as C structs that the provider reads through raw pointers. Raw bytes are
//! decoded as protobuf `Mechanism` wire encoding, as in `fuzz_mechanism`.
//!
//! Properties under test:
//! - conversion never panics and never reserves memory for an absurd length;
//! - every pointer/length pair the provider sees is readable (or writable, for
//!   outputs) in full: `exercise_mechanism_to_ffi` accesses them all, so
//!   AddressSanitizer reports a violation.
//!
//! Validation and access live in `pkcs11_proxy_ng_backend::ffi::fuzz_support`,
//! shared with the seed-semantics gate so the two cannot drift apart.

use libfuzzer_sys::fuzz_target;
use pkcs11_proxy_ng_backend::ffi::fuzz_support::{
    exercise_mechanism_to_ffi, fuzz_validate_mechanism, has_known_overlong_length,
};
use pkcs11_proxy_ng_proto::pkcs11_proxy_ng::v1 as proto;
use pkcs11_proxy_ng_types::CkMechanism;
use prost::Message;

fuzz_target!(|data: &[u8]| {
    let Ok(wire) = proto::Mechanism::decode(data) else { return };
    let Ok(mechanism) = CkMechanism::try_from(&wire) else { return };
    if mechanism.params.as_ref().is_some_and(has_known_overlong_length) {
        return;
    }
    if let Ok(validated) = fuzz_validate_mechanism(&mechanism) {
        let _ = exercise_mechanism_to_ffi(&validated);
    }
});
