//! A provider that writes past the end of an output buffer must not damage the
//! daemon's memory. openCryptoki does this when it rejects a corrupted AES-KWP
//! ciphertext: one client's request ended the daemon for all clients.
use super::*;

/// The provider's stray bytes. openCryptoki writes 8; a provider that ignores the
/// length of an RSA result would write some hundred.
const STRAY: usize = 600;

/// Writes `STRAY` bytes behind the `len` bytes at `out`.
fn overrun(out: *mut cryptoki_sys::CK_BYTE, len: usize) {
    // SAFETY: not sound by itself; the buffer under test has to have the room.
    unsafe { std::ptr::write_bytes(out, 0x5A, len + STRAY) }
}

fn admission<T>(test: impl FnOnce(&native_domain::OrdinaryGuard) -> T) -> T {
    let domain = native_domain::LifecycleDomain::new();
    domain.open_for_tests();
    let guard = domain.admit_ordinary().expect("test domain admits");
    test(&guard)
}

#[test]
fn an_overrun_of_an_exact_buffer_changes_neither_the_result_nor_other_memory() {
    for len in [0, 1, 8, 16, 40, 4096] {
        for rv in [CkRv::OK, CkRv::GENERAL_ERROR] {
            let spec = CkOutputBufferSpec {
                buffer_present: true,
                buffer_len: len as u64,
                length_pointer_null: false,
            };
            let result = admission(|admission| {
                FfiBackend::single_call_bytes_exact(admission, &spec, |out, length| {
                    // The provider sees the caller's length, not the spare room.
                    assert_eq!(unsafe { *length } as usize, len);
                    overrun(out, len);
                    rv.0 as cryptoki_sys::CK_RV
                })
            })
            .unwrap();
            assert_eq!(result.ck_rv, rv);
            assert_eq!(result.returned_len, Some(len as u64));
            let expected = (rv == CkRv::OK).then(|| SecretBytes::new(vec![0x5A; len]));
            assert_eq!(result.value, expected, "no stray byte reaches the client");
        }
    }
}

#[test]
fn an_overrun_after_a_size_query_changes_neither_the_result_nor_other_memory() {
    // The provider asks for 8 bytes, then for 24. It reports more than it was given.
    for reported in [24, 24 + STRAY] {
        let mut calls = 0;
        let bytes = FfiBackend::two_call_bytes(|out, length| {
            calls += 1;
            match calls {
                1 => *length = 8,
                2 => {
                    overrun(out, 8);
                    *length = 24;
                    return cryptoki_sys::CKR_BUFFER_TOO_SMALL;
                }
                _ => {
                    assert_eq!(*length, 24);
                    overrun(out, 24);
                    *length = reported as cryptoki_sys::CK_ULONG;
                }
            }
            cryptoki_sys::CKR_OK
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(bytes, SecretBytes::new(vec![0x5A; 24]));
    }
}
