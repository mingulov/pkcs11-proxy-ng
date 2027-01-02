//! Shim dispatch for PKCS#11 3.2 async operations (Wave 5, Option B: polling only).
//!
//! - `C_AsyncComplete` — calls client, maps CK_ASYNC_DATA
//! - `C_AsyncGetID` — returns CKR_STATE_UNSAVEABLE
//! - `C_AsyncJoin` — returns CKR_SAVED_STATE_INVALID

use cryptoki_sys::*;
use pkcs11_proxy_ng_types::*;

use super::helpers::*;
use crate::state;

// ---------------------------------------------------------------------------
// C_AsyncComplete — forwards to client, fills CK_ASYNC_DATA on success
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_async_complete(
    h_session: CK_SESSION_HANDLE,
    p_function_name: *mut CK_UTF8CHAR,
    p_async_data: *mut CK_ASYNC_DATA,
) -> CK_RV {
    catch_panics(|| {
        if p_function_name.is_null() || p_async_data.is_null() {
            return rv_err(CkRv::ARGUMENTS_BAD);
        }

        // Read the null-terminated function name string with a bounded
        // scan (W1-C6-06): no NUL within the 256-byte window (255 content
        // bytes max) is a loud ARGUMENTS_BAD, never an unbounded
        // `CStr::from_ptr` read.
        let function_name =
            match unsafe { read_bounded_cstr(p_function_name as *const std::ffi::c_char) } {
                Ok(name) => name,
                Err(e) => return rv_err(e),
            };
        let function_name = match function_name.to_str() {
            Ok(s) => s,
            Err(_) => return rv_err(CkRv::ARGUMENTS_BAD),
        };

        let result = with_client!(client => client.async_complete(
            CkSessionHandle(h_session as u64),
            function_name,
        ));

        match result {
            Ok((version, mut value, value_len, object_handle, additional_object_handle)) => {
                let output = state::take_async_output(h_session, function_name);
                let mut p_value = std::ptr::null_mut();
                if value.len() as u64 == value_len {
                    // The provider wrote into the output buffer of the
                    // original call, so that is where the bytes go. What the
                    // caller left in `pValue` is not read, as by a provider.
                    match output {
                        Some((buffer, capacity)) if value.len() <= capacity => {
                            if matches!(function_name, "C_Sign" | "C_SignFinal")
                                && state::signs_one_time_password(h_session)
                                && let Err(e) = otp_offsets_to_pointers(&mut value, buffer)
                            {
                                return rv_err(e);
                            }
                            // Safety: the application keeps the buffer of a
                            // pending call alive until the call is completed.
                            value.expose(|bytes| unsafe {
                                std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len());
                            });
                            p_value = buffer;
                        }
                        None if value.is_empty() => {}
                        _ => return rv_err(CkRv::DEVICE_ERROR),
                    }
                }
                let async_data = CK_ASYNC_DATA {
                    ulVersion: version as CK_ULONG,
                    pValue: p_value,
                    ulValue: value_len as CK_ULONG,
                    hObject: object_handle.0 as CK_OBJECT_HANDLE,
                    hAdditionalObject: additional_object_handle.0 as CK_OBJECT_HANDLE,
                };
                // Safety: not NULL (checked above), and the caller provides a
                // writable structure. It need not be initialized.
                unsafe { p_async_data.write_unaligned(async_data) };
                rv_ok()
            }
            Err(e) => rv_err(e),
        }
    })
}

// ---------------------------------------------------------------------------
// C_AsyncGetID — always returns CKR_STATE_UNSAVEABLE (Option B)
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_async_get_id(
    _h_session: CK_SESSION_HANDLE,
    _p_function_name: *mut CK_UTF8CHAR,
    _pul_operation_id: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| rv_err(CkRv::STATE_UNSAVEABLE))
}

// ---------------------------------------------------------------------------
// C_AsyncJoin — always returns CKR_SAVED_STATE_INVALID (Option B)
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_async_join(
    _h_session: CK_SESSION_HANDLE,
    _p_function_name: *mut CK_UTF8CHAR,
    _ul_id: CK_ULONG,
    _p_data: *mut CK_BYTE,
    _ul_data: CK_ULONG,
) -> CK_RV {
    catch_panics(|| rv_err(CkRv::SAVED_STATE_INVALID))
}
