use cryptoki_sys::*;
use pkcs11_proxy_ng_types::shape_descriptors::ParamAbi;
use pkcs11_proxy_ng_types::*;

use crate::state;

use super::helpers::{
    Operation, catch_panics, classify_input, dispatch_byte_output_exact,
    dispatch_byte_output_exact_no_input, input_buf_to_ck_in_buf, read_mechanism_for_transport,
    reconcile_suspect_session, resolve_suspect_mech_error, rv_err, unit_result_to_rv, with_client,
};

pub unsafe extern "C" fn c_sign_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if p_mechanism.is_null() {
            let result =
                with_client!(client => client.sign_init_cancel(CkSessionHandle(h_session as u64)));
            return unit_result_to_rv(result);
        }
        // T29 M3: same native precedence as the digest/cipher inits
        // (W1-L3-11) — uninitialized cryptoki first, then session
        // resolution before mechanism validation.
        if !state::is_initialized() {
            return rv_err(CkRv::CRYPTOKI_NOT_INITIALIZED);
        }
        if !state::is_session_known(h_session) {
            return rv_err(CkRv::SESSION_HANDLE_INVALID);
        }
        let mech = match unsafe { read_mechanism_for_transport(p_mechanism, Operation::General) } {
            Ok(mech) => mech,
            Err(e) => return rv_err(resolve_suspect_mech_error(h_session, e)),
        };
        let result = with_client!(client => client.sign_init_with_otp_abi(
            CkSessionHandle(h_session as u64),
            &mech,
            CkObjectHandle(h_key as u64),
            ParamAbi::native(),
        ));
        reconcile_suspect_session(h_session, &result);
        if result.is_ok() {
            state::set_signs_one_time_password(h_session, mech.signs_one_time_password());
        }
        unit_result_to_rv(result)
    })
}

pub unsafe extern "C" fn c_sign(
    h_session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    ul_data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_panics(|| unsafe {
        dispatch_byte_output_exact(
            h_session,
            ByteOutputFunction::Sign,
            p_data,
            ul_data_len,
            p_signature,
            pul_signature_len,
        )
    })
}

pub unsafe extern "C" fn c_sign_update(
    h_session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    ul_part_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        let part = match input_buf_to_ck_in_buf(unsafe { classify_input(p_part, ul_part_len) }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        unit_result_to_rv(
            with_client!(client => client.sign_update(CkSessionHandle(h_session as u64), part)),
        )
    })
}

pub unsafe extern "C" fn c_sign_final(
    h_session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_panics(|| unsafe {
        dispatch_byte_output_exact_no_input(
            h_session,
            ByteOutputFunction::SignFinal,
            p_signature,
            pul_signature_len,
        )
    })
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_verify_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if p_mechanism.is_null() {
            let result = with_client!(client => client.verify_init_cancel(CkSessionHandle(h_session as u64)));
            return unit_result_to_rv(result);
        }
        // T29 M3: same native precedence as the digest/cipher inits
        // (W1-L3-11) — uninitialized cryptoki first, then session
        // resolution before mechanism validation.
        if !state::is_initialized() {
            return rv_err(CkRv::CRYPTOKI_NOT_INITIALIZED);
        }
        if !state::is_session_known(h_session) {
            return rv_err(CkRv::SESSION_HANDLE_INVALID);
        }
        let mech = match unsafe { read_mechanism_for_transport(p_mechanism, Operation::General) } {
            Ok(mech) => mech,
            Err(e) => return rv_err(resolve_suspect_mech_error(h_session, e)),
        };
        let result = with_client!(client => client.verify_init(
            CkSessionHandle(h_session as u64),
            &mech,
            CkObjectHandle(h_key as u64),
        ));
        reconcile_suspect_session(h_session, &result);
        unit_result_to_rv(result)
    })
}

pub unsafe extern "C" fn c_verify(
    h_session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    ul_data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    ul_signature_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        let data = match input_buf_to_ck_in_buf(unsafe { classify_input(p_data, ul_data_len) }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let signature = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_signature, ul_signature_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        unit_result_to_rv(with_client!(client => client.verify(
            CkSessionHandle(h_session as u64),
            data,
            signature,
        )))
    })
}

pub unsafe extern "C" fn c_verify_update(
    h_session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    ul_part_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        let part = match input_buf_to_ck_in_buf(unsafe { classify_input(p_part, ul_part_len) }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        unit_result_to_rv(with_client!(client => client.verify_update(
            CkSessionHandle(h_session as u64),
            part,
        )))
    })
}

pub unsafe extern "C" fn c_verify_final(
    h_session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    ul_signature_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        let signature = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_signature, ul_signature_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        unit_result_to_rv(with_client!(client => client.verify_final(
            CkSessionHandle(h_session as u64),
            signature,
        )))
    })
}

// ---------------------------------------------------------------------------
// Recovery signatures
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_sign_recover_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if p_mechanism.is_null() {
            let result = with_client!(client => client.sign_recover_init_cancel(CkSessionHandle(h_session as u64)));
            return unit_result_to_rv(result);
        }
        // T29 M3: same native precedence as the digest/cipher inits
        // (W1-L3-11) — uninitialized cryptoki first, then session
        // resolution before mechanism validation.
        if !state::is_initialized() {
            return rv_err(CkRv::CRYPTOKI_NOT_INITIALIZED);
        }
        if !state::is_session_known(h_session) {
            return rv_err(CkRv::SESSION_HANDLE_INVALID);
        }
        let mech = match unsafe { read_mechanism_for_transport(p_mechanism, Operation::General) } {
            Ok(mech) => mech,
            Err(e) => return rv_err(resolve_suspect_mech_error(h_session, e)),
        };
        let result = with_client!(client => client.sign_recover_init(
            CkSessionHandle(h_session as u64),
            &mech,
            CkObjectHandle(h_key as u64),
        ));
        reconcile_suspect_session(h_session, &result);
        unit_result_to_rv(result)
    })
}

pub unsafe extern "C" fn c_sign_recover(
    h_session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    ul_data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_panics(|| unsafe {
        dispatch_byte_output_exact(
            h_session,
            ByteOutputFunction::SignRecover,
            p_data,
            ul_data_len,
            p_signature,
            pul_signature_len,
        )
    })
}

pub unsafe extern "C" fn c_verify_recover_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if p_mechanism.is_null() {
            let result = with_client!(client => client.verify_recover_init_cancel(
                CkSessionHandle(h_session as u64)
            ));
            return unit_result_to_rv(result);
        }
        // T29 M3: same native precedence as the digest/cipher inits
        // (W1-L3-11) — uninitialized cryptoki first, then session
        // resolution before mechanism validation.
        if !state::is_initialized() {
            return rv_err(CkRv::CRYPTOKI_NOT_INITIALIZED);
        }
        if !state::is_session_known(h_session) {
            return rv_err(CkRv::SESSION_HANDLE_INVALID);
        }
        let mech = match unsafe { read_mechanism_for_transport(p_mechanism, Operation::General) } {
            Ok(mech) => mech,
            Err(e) => return rv_err(resolve_suspect_mech_error(h_session, e)),
        };
        let result = with_client!(client => client.verify_recover_init(
            CkSessionHandle(h_session as u64),
            &mech,
            CkObjectHandle(h_key as u64),
        ));
        reconcile_suspect_session(h_session, &result);
        unit_result_to_rv(result)
    })
}

pub unsafe extern "C" fn c_verify_recover(
    h_session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    ul_signature_len: CK_ULONG,
    p_data: CK_BYTE_PTR,
    pul_data_len: CK_ULONG_PTR,
) -> CK_RV {
    catch_panics(|| unsafe {
        dispatch_byte_output_exact(
            h_session,
            ByteOutputFunction::VerifyRecover,
            p_signature,
            ul_signature_len,
            p_data,
            pul_data_len,
        )
    })
}

// ---------------------------------------------------------------------------
// Digest
// ---------------------------------------------------------------------------
