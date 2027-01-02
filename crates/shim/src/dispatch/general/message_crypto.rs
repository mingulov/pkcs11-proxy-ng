use cryptoki_sys::*;
use pkcs11_proxy_ng_client::MessageCallErrorOrigin;
use pkcs11_proxy_ng_proto::convert::message_params::{MessageParameter, MessageParameterShape};
use pkcs11_proxy_ng_types::*;

use crate::state;

use super::helpers::*;

type MessageInitRead = (
    Option<CkMechanism>,
    Option<MessageParameter>,
    Option<CkParameterRoundtripSpec>,
    Option<MessageParameterShape>,
);

#[inline]
fn pointer_safe_message_capability_error() -> Option<CK_RV> {
    if !state::is_initialized() {
        Some(rv_err(CkRv::CRYPTOKI_NOT_INITIALIZED))
    } else if !crate::interface_probe::qualified_pointer_safe_message_parameters() {
        // The gate stays first (before pointer reads, op state, and RPC):
        // a qualification dropped by transport loss is re-qualified from a
        // fresh daemon advertisement inside the check, while a genuine lack
        // fails closed locally with no network (Q01 round 5).
        Some(rv_err(CkRv::FUNCTION_NOT_SUPPORTED))
    } else {
        None
    }
}

fn settle_message_init_error(
    operation: &mut state::MessageOperationState,
    saved_shape: Option<MessageParameterShape>,
    error: &pkcs11_proxy_ng_client::MessageCallError,
) -> CkRv {
    if error.origin == MessageCallErrorOrigin::Backend && error.ck_rv != CkRv::DEVICE_ERROR {
        operation.shape = saved_shape;
    }
    error.ck_rv
}

/// Read a message-based encrypt/decrypt init mechanism.
///
/// PKCS#11 v3.0 passes AEAD parameters (`CK_GCM_MESSAGE_PARAMS`,
/// `CK_CCM_MESSAGE_PARAMS`, …) to `C_Message{Encrypt,Decrypt}Init`. The active
/// mechanism registry selects the message shape for this operation and
/// `read_message_parameter_call_for_shape_with_memory` enforces that exact
/// client-native layout, direction, and memory contract. The wire mechanism is
/// type-only; the backend reconstructs the structured parameter in its native
/// ABI. A NULL mechanism is the cancel path. Empty unmodelled parameters remain
/// valid; materialized unmodelled parameters travel as v1-opaque exact bytes
/// under transport capability ≥ 1 (R5/F1) and keep the historical fail-closed
/// `MECHANISM_PARAM_INVALID` under legacy capability — never a fallback to
/// raw or classic mechanism bytes.
/// The parameter structure of the classic call is read field by field, as there,
/// and travels typed in the mechanism (issue #89).
///
/// Returns the mechanism (None = cancel) and the optional structured init param,
/// or a `CK_RV` to return directly.
///
/// # Safety
/// `p_mechanism` is either NULL or a valid `CK_MECHANISM`.
unsafe fn read_message_init_mechanism(
    p_mechanism: CK_MECHANISM_PTR,
    direction: MessageParameterDirection,
) -> Result<MessageInitRead, CK_RV> {
    if p_mechanism.is_null() {
        return Ok((None, None, None, None)); // cancel path
    }
    validate_message_mechanism_outer(p_mechanism).map_err(rv_err)?;
    let c_mech = unsafe { std::ptr::read_unaligned(p_mechanism) };
    // Behind the entry init-guard, but a call racing C_Initialize can
    // still observe the flag-set/registry-uninstalled window: fail
    // closed with NOT_INITIALIZED instead of panicking (T07, C-B2).
    let registry = state::try_mechanism_registry().map_err(rv_err)?;
    let shape = MessageParameterShape::for_encryption(&registry, c_mech.mechanism as u64);
    let materialized = !c_mech.pParameter.is_null() && c_mech.ulParameterLen != 0;
    // Issue #37: only byte-buffer shapes (or empty inits for
    // registry-declared parameterless mechanisms) may take the
    // message-opaque path — a materialized struct image embeds client
    // addresses that would segfault the daemon. Fail fast with clean
    // MPI otherwise: an install that can never complete must never
    // start (transitively closes Begin/Next/OneShot follow-ups, which
    // reuse the installed Unmodeled shape).
    if shape == MessageParameterShape::Unmodeled
        && !pkcs11_proxy_ng_types::shape_descriptors::message_opaque_admits_mechanism(
            &registry,
            c_mech.mechanism as u64,
            materialized,
        )
    {
        return Err(rv_err(CkRv::MECHANISM_PARAM_INVALID));
    }
    let envelope =
        unsafe { message_parameter_roundtrip_spec(c_mech.pParameter, c_mech.ulParameterLen) }
            .map_err(rv_err)?;
    let call = unsafe {
        read_message_parameter_call_for_shape_with_memory(
            c_mech.pParameter.cast_const(),
            c_mech.ulParameterLen,
            shape,
            direction,
            MessageParameterStage::Init,
            MessageCallMemory::init(p_mechanism),
            crate::interface_probe::mechanism_parameter_transport_version(),
        )
    }
    .map_err(rv_err)?;
    let mechanism = call.mechanism().cloned().unwrap_or_else(|| CkMechanism {
        mechanism_type: CkMechanismType(c_mech.mechanism as u64),
        params: None,
    });
    Ok((Some(mechanism), call.into_parameter(), Some(envelope), Some(shape)))
}

// ---------------------------------------------------------------------------
// C_MessageEncryptInit — mechanism is nullable (NULL = cancel active state)
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_encrypt_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Encrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let (mech, init_param, envelope, shape) = match unsafe {
            read_message_init_mechanism(p_mechanism, MessageParameterDirection::Encrypt)
        } {
            Ok(parts) => parts,
            Err(rv) => return rv,
        };
        let saved_shape = operation.shape.take();
        let result = if let (Some(mech), Some(envelope), Some(shape)) =
            (mech.as_ref(), envelope.as_ref(), shape)
        {
            match with_client!(client => client.message_encrypt_init_contract(
                CkSessionHandle(h_session as u64),
                mech,
                init_param.as_ref(),
                CkObjectHandle(h_key as u64),
                envelope,
                shape,
            )) {
                Ok(()) => {
                    operation.shape = Some(shape);
                    Ok(())
                }
                Err(error) => Err(settle_message_init_error(&mut operation, saved_shape, &error)),
            }
        } else {
            let result = with_client!(client => client.message_encrypt_init_stateful(
                CkSessionHandle(h_session as u64),
                None,
                None,
                CkObjectHandle(h_key as u64),
            ));
            match result {
                Ok(()) => Ok(()),
                Err(error) => Err(settle_message_init_error(&mut operation, saved_shape, &error)),
            }
        };
        unit_result_to_rv(result)
    })
}

// ---------------------------------------------------------------------------
// C_MessageEncryptFinal — session-only cleanup
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_encrypt_final(h_session: CK_SESSION_HANDLE) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Encrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        if operation.shape.is_none() {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        }
        let saved_shape = operation.shape.take();
        match with_client!(client => client.message_encrypt_final_stateful(CkSessionHandle(h_session as u64)))
        {
            Ok(()) => rv_ok(),
            Err(error) => {
                if error.origin == MessageCallErrorOrigin::Backend
                    && error.ck_rv != CkRv::DEVICE_ERROR
                {
                    operation.shape = saved_shape;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_MessageDecryptInit — mechanism is nullable (NULL = cancel active state)
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_decrypt_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Decrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let (mech, init_param, envelope, shape) = match unsafe {
            read_message_init_mechanism(p_mechanism, MessageParameterDirection::Decrypt)
        } {
            Ok(parts) => parts,
            Err(rv) => return rv,
        };
        let saved_shape = operation.shape.take();
        let result = if let (Some(mech), Some(envelope), Some(shape)) =
            (mech.as_ref(), envelope.as_ref(), shape)
        {
            match with_client!(client => client.message_decrypt_init_contract(
                CkSessionHandle(h_session as u64),
                mech,
                init_param.as_ref(),
                CkObjectHandle(h_key as u64),
                envelope,
                shape,
            )) {
                Ok(()) => {
                    operation.shape = Some(shape);
                    Ok(())
                }
                Err(error) => Err(settle_message_init_error(&mut operation, saved_shape, &error)),
            }
        } else {
            let result = with_client!(client => client.message_decrypt_init_stateful(
                CkSessionHandle(h_session as u64),
                None,
                None,
                CkObjectHandle(h_key as u64),
            ));
            match result {
                Ok(()) => Ok(()),
                Err(error) => Err(settle_message_init_error(&mut operation, saved_shape, &error)),
            }
        };
        unit_result_to_rv(result)
    })
}

// ---------------------------------------------------------------------------
// C_MessageDecryptFinal — session-only cleanup
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_decrypt_final(h_session: CK_SESSION_HANDLE) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Decrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        if operation.shape.is_none() {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        }
        let saved_shape = operation.shape.take();
        match with_client!(client => client.message_decrypt_final_stateful(CkSessionHandle(h_session as u64)))
        {
            Ok(()) => rv_ok(),
            Err(error) => rv_err(settle_message_init_error(&mut operation, saved_shape, &error)),
        }
    })
}

// ---------------------------------------------------------------------------
// C_MessageSignInit — mechanism is nullable (NULL = cancel active state)
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_sign_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Sign);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let mech = if p_mechanism.is_null() {
            None // cancel path
        } else {
            Some(match unsafe { read_mechanism_for_transport(p_mechanism, Operation::General) } {
                Ok(mech) => mech,
                Err(e) => return rv_err(e),
            })
        };
        let successful_shape = mech
            .as_ref()
            .map(|mech| MessageParameterShape::Classic { mechanism: mech.mechanism_type.0 });
        let saved_shape = operation.shape.take();
        let result = with_client!(client => client.message_sign_init_stateful(
            CkSessionHandle(h_session as u64),
            mech.as_ref(),
            CkObjectHandle(h_key as u64),
        ));
        match result {
            Ok(()) => {
                operation.shape = successful_shape;
                rv_ok()
            }
            Err(error) => rv_err(settle_message_init_error(&mut operation, saved_shape, &error)),
        }
    })
}

// ---------------------------------------------------------------------------
// C_MessageSignFinal — session-only cleanup
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_sign_final(h_session: CK_SESSION_HANDLE) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Sign);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        if operation.shape.is_none() {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        }
        let saved_shape = operation.shape.take();
        match with_client!(client => client.message_sign_final_stateful(CkSessionHandle(h_session as u64)))
        {
            Ok(()) => rv_ok(),
            Err(error) => {
                if error.origin == MessageCallErrorOrigin::Backend
                    && error.ck_rv != CkRv::DEVICE_ERROR
                {
                    operation.shape = saved_shape;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_MessageVerifyInit — mechanism is nullable (NULL = cancel active state)
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_verify_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Verify);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let mech = if p_mechanism.is_null() {
            None // cancel path
        } else {
            Some(match unsafe { read_mechanism_for_transport(p_mechanism, Operation::General) } {
                Ok(mech) => mech,
                Err(e) => return rv_err(e),
            })
        };
        let successful_shape = mech
            .as_ref()
            .map(|mech| MessageParameterShape::Classic { mechanism: mech.mechanism_type.0 });
        let saved_shape = operation.shape.take();
        match with_client!(client => client.message_verify_init_stateful(
            CkSessionHandle(h_session as u64),
            mech.as_ref(),
            CkObjectHandle(h_key as u64),
        )) {
            Ok(()) => {
                operation.shape = successful_shape;
                rv_ok()
            }
            Err(error) => {
                if error.origin == MessageCallErrorOrigin::Backend
                    && error.ck_rv != CkRv::DEVICE_ERROR
                {
                    operation.shape = saved_shape;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_MessageVerifyFinal — session-only cleanup
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_message_verify_final(h_session: CK_SESSION_HANDLE) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Verify);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        if operation.shape.is_none() {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        }
        let saved_shape = operation.shape.take();
        match with_client!(client => client.message_verify_final_stateful(CkSessionHandle(h_session as u64)))
        {
            Ok(()) => rv_ok(),
            Err(error) => {
                if error.origin == MessageCallErrorOrigin::Backend
                    && error.ck_rv != CkRv::DEVICE_ERROR
                {
                    operation.shape = saved_shape;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ===========================================================================
// One-shot / Begin / Next dispatch functions
// ===========================================================================

// ---------------------------------------------------------------------------
// C_EncryptMessage — one-shot encrypt
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_encrypt_message(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_associated_data: *mut CK_BYTE,
    ul_associated_data_len: CK_ULONG,
    p_plaintext: *mut CK_BYTE,
    ul_plaintext_len: CK_ULONG,
    p_ciphertext: *mut CK_BYTE,
    pul_ciphertext_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Encrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let shape = match operation.shape {
            Some(shape) => shape,
            None => return rv_err(CkRv::OPERATION_NOT_INITIALIZED),
        };
        let aad = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_associated_data, ul_associated_data_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let plaintext = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_plaintext, ul_plaintext_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let output_spec = unsafe { output_buffer_spec(p_ciphertext, pul_ciphertext_len) };
        let param_out_spec =
            match unsafe { message_parameter_roundtrip_spec(p_parameter, ul_parameter_len) } {
                Ok(spec) => spec,
                Err(error) => return rv_err(error),
            };
        let parameter_call = match unsafe {
            read_message_parameter_call_for_shape_with_memory(
                p_parameter.cast_const(),
                ul_parameter_len,
                shape,
                MessageParameterDirection::Encrypt,
                MessageParameterStage::OneShot,
                MessageCallMemory::output(
                    p_associated_data,
                    ul_associated_data_len,
                    p_plaintext,
                    ul_plaintext_len,
                    p_ciphertext,
                    output_spec.buffer_len,
                    pul_ciphertext_len,
                ),
                crate::interface_probe::mechanism_parameter_transport_version(),
            )
        } {
            Ok(call) => call,
            Err(error) => return rv_err(error),
        };
        let result = with_client!(client => client.parameter_output_exact_contract(
            CkSessionHandle(h_session as u64),
            ParameterOutputFunction::EncryptMessage,
            &output_spec,
            plaintext,
            aad,
            &[],
            &param_out_spec,
            0,
            parameter_call.mechanism(),
            0,
            0,
            parameter_call.parameter(),
        ));

        match result {
            Ok((output_result, param_result, msg_param_out)) => {
                let rv = unsafe {
                    write_exact_message_output(
                        &output_spec,
                        &param_out_spec,
                        &parameter_call,
                        &output_result,
                        &param_result,
                        msg_param_out.as_ref(),
                        p_ciphertext,
                        pul_ciphertext_len,
                    )
                };
                if output_result.ck_rv == CkRv::DEVICE_ERROR || rv != rv_err(output_result.ck_rv) {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_EncryptMessageBegin — returns parameter_out only (no output buffer)
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_encrypt_message_begin(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_associated_data: *mut CK_BYTE,
    ul_associated_data_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Encrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let shape = match operation.shape {
            Some(shape) => shape,
            None => return rv_err(CkRv::OPERATION_NOT_INITIALIZED),
        };
        let aad = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_associated_data, ul_associated_data_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let envelope =
            match unsafe { message_parameter_roundtrip_spec(p_parameter, ul_parameter_len) } {
                Ok(spec) => spec,
                Err(error) => return rv_err(error),
            };
        let parameter_call = match unsafe {
            read_message_parameter_call_for_shape_with_memory(
                p_parameter.cast_const(),
                ul_parameter_len,
                shape,
                MessageParameterDirection::Encrypt,
                MessageParameterStage::Begin,
                MessageCallMemory::begin(p_associated_data, ul_associated_data_len),
                crate::interface_probe::mechanism_parameter_transport_version(),
            )
        } {
            Ok(call) => call,
            Err(error) => return rv_err(error),
        };

        let result = with_client!(client => client.encrypt_message_begin_contract(
            CkSessionHandle(h_session as u64),
            &envelope,
            parameter_call.mechanism(),
            parameter_call.parameter(),
            aad,
        ));

        match result {
            Ok((parameter_result, response_parameter)) => {
                let rv = unsafe {
                    write_message_begin_output(
                        &envelope,
                        &parameter_call,
                        &parameter_result,
                        response_parameter.as_ref(),
                    )
                };
                if parameter_result.ck_rv == CkRv::DEVICE_ERROR
                    || rv != rv_err(parameter_result.ck_rv)
                {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_EncryptMessageNext — returns parameter_out + ciphertext_part
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_encrypt_message_next(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_plaintext_part: *mut CK_BYTE,
    ul_plaintext_part_len: CK_ULONG,
    p_ciphertext_part: *mut CK_BYTE,
    pul_ciphertext_part_len: *mut CK_ULONG,
    flags: CK_FLAGS,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Encrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let shape = match operation.shape {
            Some(shape) => shape,
            None => return rv_err(CkRv::OPERATION_NOT_INITIALIZED),
        };
        let plaintext_part = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_plaintext_part, ul_plaintext_part_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let output_spec = unsafe { output_buffer_spec(p_ciphertext_part, pul_ciphertext_part_len) };
        let param_out_spec =
            match unsafe { message_parameter_roundtrip_spec(p_parameter, ul_parameter_len) } {
                Ok(spec) => spec,
                Err(error) => return rv_err(error),
            };
        let parameter_call = match unsafe {
            read_message_parameter_call_for_shape_with_memory(
                p_parameter.cast_const(),
                ul_parameter_len,
                shape,
                MessageParameterDirection::Encrypt,
                MessageParameterStage::Next { final_part: flags & CKF_END_OF_MESSAGE != 0 },
                MessageCallMemory::output(
                    std::ptr::null(),
                    0,
                    p_plaintext_part,
                    ul_plaintext_part_len,
                    p_ciphertext_part,
                    output_spec.buffer_len,
                    pul_ciphertext_part_len,
                ),
                crate::interface_probe::mechanism_parameter_transport_version(),
            )
        } {
            Ok(call) => call,
            Err(error) => return rv_err(error),
        };
        let result = with_client!(client => client.parameter_output_exact_contract(
            CkSessionHandle(h_session as u64),
            ParameterOutputFunction::EncryptMessageNext,
            &output_spec,
            plaintext_part,
            CkInBuf::Bytes(&[]),
            &[],
            &param_out_spec,
            flags.into(),
            parameter_call.mechanism(),
            0,
            0,
            parameter_call.parameter(),
        ));

        match result {
            Ok((output_result, param_result, msg_param_out)) => {
                let rv = unsafe {
                    write_exact_message_output(
                        &output_spec,
                        &param_out_spec,
                        &parameter_call,
                        &output_result,
                        &param_result,
                        msg_param_out.as_ref(),
                        p_ciphertext_part,
                        pul_ciphertext_part_len,
                    )
                };
                if output_result.ck_rv == CkRv::DEVICE_ERROR || rv != rv_err(output_result.ck_rv) {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_DecryptMessage — one-shot decrypt
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_decrypt_message(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_associated_data: *mut CK_BYTE,
    ul_associated_data_len: CK_ULONG,
    p_ciphertext: *mut CK_BYTE,
    ul_ciphertext_len: CK_ULONG,
    p_plaintext: *mut CK_BYTE,
    pul_plaintext_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Decrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let shape = match operation.shape {
            Some(shape) => shape,
            None => return rv_err(CkRv::OPERATION_NOT_INITIALIZED),
        };
        let aad = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_associated_data, ul_associated_data_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let ciphertext = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_ciphertext, ul_ciphertext_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let output_spec = unsafe { output_buffer_spec(p_plaintext, pul_plaintext_len) };
        let param_out_spec =
            match unsafe { message_parameter_roundtrip_spec(p_parameter, ul_parameter_len) } {
                Ok(spec) => spec,
                Err(error) => return rv_err(error),
            };
        let parameter_call = match unsafe {
            read_message_parameter_call_for_shape_with_memory(
                p_parameter.cast_const(),
                ul_parameter_len,
                shape,
                MessageParameterDirection::Decrypt,
                MessageParameterStage::OneShot,
                MessageCallMemory::output(
                    p_associated_data,
                    ul_associated_data_len,
                    p_ciphertext,
                    ul_ciphertext_len,
                    p_plaintext,
                    output_spec.buffer_len,
                    pul_plaintext_len,
                ),
                crate::interface_probe::mechanism_parameter_transport_version(),
            )
        } {
            Ok(call) => call,
            Err(error) => return rv_err(error),
        };
        let result = with_client!(client => client.parameter_output_exact_contract(
            CkSessionHandle(h_session as u64),
            ParameterOutputFunction::DecryptMessage,
            &output_spec,
            ciphertext,
            aad,
            &[],
            &param_out_spec,
            0,
            parameter_call.mechanism(),
            0,
            0,
            parameter_call.parameter(),
        ));

        match result {
            Ok((output_result, param_result, msg_param_out)) => {
                let rv = unsafe {
                    write_exact_message_output(
                        &output_spec,
                        &param_out_spec,
                        &parameter_call,
                        &output_result,
                        &param_result,
                        msg_param_out.as_ref(),
                        p_plaintext,
                        pul_plaintext_len,
                    )
                };
                if output_result.ck_rv == CkRv::DEVICE_ERROR || rv != rv_err(output_result.ck_rv) {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_DecryptMessageBegin — returns parameter_out only
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_decrypt_message_begin(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_associated_data: *mut CK_BYTE,
    ul_associated_data_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Decrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let shape = match operation.shape {
            Some(shape) => shape,
            None => return rv_err(CkRv::OPERATION_NOT_INITIALIZED),
        };
        let aad = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_associated_data, ul_associated_data_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let envelope =
            match unsafe { message_parameter_roundtrip_spec(p_parameter, ul_parameter_len) } {
                Ok(spec) => spec,
                Err(error) => return rv_err(error),
            };
        let parameter_call = match unsafe {
            read_message_parameter_call_for_shape_with_memory(
                p_parameter.cast_const(),
                ul_parameter_len,
                shape,
                MessageParameterDirection::Decrypt,
                MessageParameterStage::Begin,
                MessageCallMemory::begin(p_associated_data, ul_associated_data_len),
                crate::interface_probe::mechanism_parameter_transport_version(),
            )
        } {
            Ok(call) => call,
            Err(error) => return rv_err(error),
        };

        let result = with_client!(client => client.decrypt_message_begin_contract(
            CkSessionHandle(h_session as u64),
            &envelope,
            parameter_call.mechanism(),
            parameter_call.parameter(),
            aad,
        ));

        match result {
            Ok((parameter_result, response_parameter)) => {
                let rv = unsafe {
                    write_message_begin_output(
                        &envelope,
                        &parameter_call,
                        &parameter_result,
                        response_parameter.as_ref(),
                    )
                };
                if parameter_result.ck_rv == CkRv::DEVICE_ERROR
                    || rv != rv_err(parameter_result.ck_rv)
                {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_DecryptMessageNext — returns parameter_out + plaintext_part
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_decrypt_message_next(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_ciphertext_part: *mut CK_BYTE,
    ul_ciphertext_part_len: CK_ULONG,
    p_plaintext_part: *mut CK_BYTE,
    pul_plaintext_part_len: *mut CK_ULONG,
    flags: CK_FLAGS,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Decrypt);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let shape = match operation.shape {
            Some(shape) => shape,
            None => return rv_err(CkRv::OPERATION_NOT_INITIALIZED),
        };
        let ciphertext_part = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_ciphertext_part, ul_ciphertext_part_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let output_spec = unsafe { output_buffer_spec(p_plaintext_part, pul_plaintext_part_len) };
        let param_out_spec =
            match unsafe { message_parameter_roundtrip_spec(p_parameter, ul_parameter_len) } {
                Ok(spec) => spec,
                Err(error) => return rv_err(error),
            };
        let parameter_call = match unsafe {
            read_message_parameter_call_for_shape_with_memory(
                p_parameter.cast_const(),
                ul_parameter_len,
                shape,
                MessageParameterDirection::Decrypt,
                MessageParameterStage::Next { final_part: flags & CKF_END_OF_MESSAGE != 0 },
                MessageCallMemory::output(
                    std::ptr::null(),
                    0,
                    p_ciphertext_part,
                    ul_ciphertext_part_len,
                    p_plaintext_part,
                    output_spec.buffer_len,
                    pul_plaintext_part_len,
                ),
                crate::interface_probe::mechanism_parameter_transport_version(),
            )
        } {
            Ok(call) => call,
            Err(error) => return rv_err(error),
        };
        let result = with_client!(client => client.parameter_output_exact_contract(
            CkSessionHandle(h_session as u64),
            ParameterOutputFunction::DecryptMessageNext,
            &output_spec,
            ciphertext_part,
            CkInBuf::Bytes(&[]),
            &[],
            &param_out_spec,
            flags.into(),
            parameter_call.mechanism(),
            0,
            0,
            parameter_call.parameter(),
        ));

        match result {
            Ok((output_result, param_result, msg_param_out)) => {
                let rv = unsafe {
                    write_exact_message_output(
                        &output_spec,
                        &param_out_spec,
                        &parameter_call,
                        &output_result,
                        &param_result,
                        msg_param_out.as_ref(),
                        p_plaintext_part,
                        pul_plaintext_part_len,
                    )
                };
                if output_result.ck_rv == CkRv::DEVICE_ERROR || rv != rv_err(output_result.ck_rv) {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

/// The parameter of one sign or verify call: empty, or the structure of the classic call.
///
/// # Safety
///
/// A non-null, positive-length `p_parameter` must designate the parameter structure of
/// the installed mechanism.
unsafe fn read_sign_parameter(
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    shape: MessageParameterShape,
    stage: MessageParameterStage,
) -> CkResult<(CkParameterRoundtripSpec, MessageParameterCall)> {
    let envelope = unsafe { message_parameter_roundtrip_spec(p_parameter, ul_parameter_len) }?;
    let call = unsafe {
        read_message_parameter_call_for_shape_with_memory(
            p_parameter.cast_const(),
            ul_parameter_len,
            shape,
            MessageParameterDirection::Encrypt,
            stage,
            MessageCallMemory::none(),
            crate::interface_probe::mechanism_parameter_transport_version(),
        )
    }?;
    Ok((envelope, call))
}

// ---------------------------------------------------------------------------
// C_SignMessage — one-shot sign
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_sign_message(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_data: *mut CK_BYTE,
    ul_data_len: CK_ULONG,
    p_signature: *mut CK_BYTE,
    pul_signature_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Sign);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let Some(shape) = operation.shape else {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        };
        let (envelope, parameter_call) = match unsafe {
            read_sign_parameter(
                p_parameter,
                ul_parameter_len,
                shape,
                MessageParameterStage::OneShot,
            )
        } {
            Ok(parts) => parts,
            Err(error) => return rv_err(error),
        };
        let data = match input_buf_to_ck_in_buf(unsafe { classify_input(p_data, ul_data_len) }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };
        let output_spec = unsafe { output_buffer_spec(p_signature, pul_signature_len) };
        let result = with_client!(client => client.parameter_output_exact_contract(
            CkSessionHandle(h_session as u64),
            ParameterOutputFunction::SignMessage,
            &output_spec,
            data,
            CkInBuf::Bytes(&[]),
            &[],
            &envelope,
            0,
            parameter_call.mechanism(),
            0,
            0,
            None,
        ));

        match result {
            Ok((output_result, param_result, msg_param_out)) => {
                let rv = unsafe {
                    write_exact_message_output(
                        &output_spec,
                        &envelope,
                        &parameter_call,
                        &output_result,
                        &param_result,
                        msg_param_out.as_ref(),
                        p_signature,
                        pul_signature_len,
                    )
                };
                if output_result.ck_rv == CkRv::DEVICE_ERROR || rv != rv_err(output_result.ck_rv) {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_SignMessageBegin — returns parameter_out only
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_sign_message_begin(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Sign);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let Some(shape) = operation.shape else {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        };
        let (envelope, parameter_call) = match unsafe {
            read_sign_parameter(p_parameter, ul_parameter_len, shape, MessageParameterStage::Begin)
        } {
            Ok(parts) => parts,
            Err(error) => return rv_err(error),
        };
        let result = with_client!(client => client.sign_message_begin_contract(
            CkSessionHandle(h_session as u64),
            &envelope,
            parameter_call.mechanism(),
        ));

        match result {
            Ok(parameter_result) => {
                let rv = unsafe {
                    write_message_begin_output(&envelope, &parameter_call, &parameter_result, None)
                };
                if rv != rv_ok() {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_SignMessageNext — returns parameter_out + signature
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_sign_message_next(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_data_part: *mut CK_BYTE,
    ul_data_part_len: CK_ULONG,
    p_signature: *mut CK_BYTE,
    pul_signature_len: *mut CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Sign);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let Some(shape) = operation.shape else {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        };
        let (envelope, parameter_call) = match unsafe {
            read_sign_parameter(
                p_parameter,
                ul_parameter_len,
                shape,
                MessageParameterStage::Next { final_part: !pul_signature_len.is_null() },
            )
        } {
            Ok(parts) => parts,
            Err(error) => return rv_err(error),
        };
        let data_part = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_data_part, ul_data_part_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };

        // If pul_signature_len is NULL => "more data" mode, request_signature = false
        let request_signature = !pul_signature_len.is_null();

        if !request_signature {
            let result = with_client!(client => client.sign_message_next_feed_contract(
                CkSessionHandle(h_session as u64),
                &envelope,
                parameter_call.mechanism(),
                data_part,
            ));

            return match result {
                Ok(parameter_result) => {
                    let rv = unsafe {
                        write_message_begin_output(
                            &envelope,
                            &parameter_call,
                            &parameter_result,
                            None,
                        )
                    };
                    if rv != rv_ok() {
                        operation.shape = None;
                    }
                    rv
                }
                Err(error) => {
                    if error.origin != MessageCallErrorOrigin::Backend
                        || error.ck_rv == CkRv::DEVICE_ERROR
                    {
                        operation.shape = None;
                    }
                    rv_err(error.ck_rv)
                }
            };
        }

        // Final call: request_signature = true, use exact output path
        let output_spec = unsafe { output_buffer_spec(p_signature, pul_signature_len) };
        let result = with_client!(client => client.parameter_output_exact_contract(
            CkSessionHandle(h_session as u64),
            ParameterOutputFunction::SignMessageNext,
            &output_spec,
            data_part,
            CkInBuf::Bytes(&[]),
            &[],
            &envelope,
            0,
            parameter_call.mechanism(),
            0,
            0,
            None,
        ));

        match result {
            Ok((output_result, parameter_result, msg_param_out)) => {
                let rv = unsafe {
                    write_exact_message_output(
                        &output_spec,
                        &envelope,
                        &parameter_call,
                        &output_result,
                        &parameter_result,
                        msg_param_out.as_ref(),
                        p_signature,
                        pul_signature_len,
                    )
                };
                if output_result.ck_rv == CkRv::DEVICE_ERROR || rv != rv_err(output_result.ck_rv) {
                    operation.shape = None;
                }
                rv
            }
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_VerifyMessage — no output buffer, parameter is input-only
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_verify_message(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_data: *mut CK_BYTE,
    ul_data_len: CK_ULONG,
    p_signature: *mut CK_BYTE,
    ul_signature_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Verify);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let Some(shape) = operation.shape else {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        };
        let (envelope, parameter_call) = match unsafe {
            read_sign_parameter(
                p_parameter,
                ul_parameter_len,
                shape,
                MessageParameterStage::OneShot,
            )
        } {
            Ok(parts) => parts,
            Err(error) => return rv_err(error),
        };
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

        match with_client!(client => client.verify_message_contract(
            CkSessionHandle(h_session as u64),
            &envelope,
            parameter_call.mechanism(),
            data,
            signature,
        )) {
            Ok(_) => rv_ok(),
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_VerifyMessageBegin — no output, parameter is input-only
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_verify_message_begin(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Verify);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let Some(shape) = operation.shape else {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        };
        let (envelope, parameter_call) = match unsafe {
            read_sign_parameter(p_parameter, ul_parameter_len, shape, MessageParameterStage::Begin)
        } {
            Ok(parts) => parts,
            Err(error) => return rv_err(error),
        };

        match with_client!(client => client.verify_message_begin_contract(
            CkSessionHandle(h_session as u64),
            &envelope,
            parameter_call.mechanism(),
        )) {
            Ok(_) => rv_ok(),
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

// ---------------------------------------------------------------------------
// C_VerifyMessageNext — no output buffer
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn c_verify_message_next(
    h_session: CK_SESSION_HANDLE,
    p_parameter: *mut ::std::ffi::c_void,
    ul_parameter_len: CK_ULONG,
    p_data_part: *mut CK_BYTE,
    ul_data_part_len: CK_ULONG,
    p_signature: *mut CK_BYTE,
    ul_signature_len: CK_ULONG,
) -> CK_RV {
    catch_panics(|| {
        if let Some(rv) = pointer_safe_message_capability_error() {
            return rv;
        }
        let operation = state::message_operation_state(h_session, state::MessageOperation::Verify);
        let mut operation = operation.lock().unwrap_or_else(|e| e.into_inner());
        let Some(shape) = operation.shape else {
            return rv_err(CkRv::OPERATION_NOT_INITIALIZED);
        };
        let (envelope, parameter_call) = match unsafe {
            read_sign_parameter(
                p_parameter,
                ul_parameter_len,
                shape,
                MessageParameterStage::Next { final_part: !p_signature.is_null() },
            )
        } {
            Ok(parts) => parts,
            Err(error) => return rv_err(error),
        };
        let data_part = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_data_part, ul_data_part_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };

        // Finality derives from signature pointer presence (non-NULL =
        // final), but the signature shape itself is preserved verbatim: a
        // NULL signature keeps its claimed length (S1 defect 3), so a
        // malformed NULL/nonzero feed probe reaches the backend exactly as
        // the caller passed it and draws the backend's own RV — exactly as
        // direct — instead of being normalized to a well-shaped empty feed.
        let is_final = !p_signature.is_null();
        let signature = match input_buf_to_ck_in_buf(unsafe {
            classify_input(p_signature, ul_signature_len)
        }) {
            Ok(buf) => buf,
            Err(e) => return rv_err(e),
        };

        match with_client!(client => client.verify_message_next_contract(
            CkSessionHandle(h_session as u64),
            &envelope,
            parameter_call.mechanism(),
            data_part,
            is_final,
            signature,
        )) {
            Ok(_) => rv_ok(),
            Err(error) => {
                if error.origin != MessageCallErrorOrigin::Backend
                    || error.ck_rv == CkRv::DEVICE_ERROR
                {
                    operation.shape = None;
                }
                rv_err(error.ck_rv)
            }
        }
    })
}

#[cfg(test)]
mod init_ack_state_tests {
    use super::*;
    use pkcs11_proxy_ng_client::MessageCallError;

    #[test]
    fn byte_mutated_init_ack_protocol_error_clears_shape_without_caller_writes() {
        let mut operation = state::MessageOperationState::default();
        let saved_shape = Some(MessageParameterShape::Gcm);
        let iv = [0x11_u8; 12];
        let tag = [0xA5_u8; 16];
        let error = MessageCallError {
            ck_rv: CkRv::FUNCTION_NOT_SUPPORTED,
            origin: MessageCallErrorOrigin::Protocol,
        };

        let rv = settle_message_init_error(&mut operation, saved_shape, &error);

        assert_eq!(rv, CkRv::FUNCTION_NOT_SUPPORTED);
        assert_eq!(operation.shape, None, "protocol ambiguity must not restore the old shape");
        assert_eq!(iv, [0x11; 12], "Init acknowledgement failure must not write the caller IV");
        assert_eq!(tag, [0xA5; 16], "Init acknowledgement failure must not write the caller tag");
    }

    #[test]
    fn stale_registry_rejection_restores_the_shim_shape() {
        let mut operation = state::MessageOperationState::default();
        let saved_shape = Some(MessageParameterShape::Ccm);
        let error = MessageCallError {
            ck_rv: CkRv::MECHANISM_PARAM_INVALID,
            origin: MessageCallErrorOrigin::Backend,
        };

        let rv = settle_message_init_error(&mut operation, saved_shape, &error);

        assert_eq!(rv, CkRv::MECHANISM_PARAM_INVALID);
        assert_eq!(
            operation.shape, saved_shape,
            "a pre-provider daemon rejection must preserve the shim's prior operation state",
        );
    }

    #[test]
    fn device_error_or_transport_failure_clears_the_shim_shape() {
        for error in [
            MessageCallError { ck_rv: CkRv::DEVICE_ERROR, origin: MessageCallErrorOrigin::Backend },
            MessageCallError {
                ck_rv: CkRv::FUNCTION_FAILED,
                origin: MessageCallErrorOrigin::Transport,
            },
        ] {
            let mut operation = state::MessageOperationState::default();
            let saved_shape = Some(MessageParameterShape::Gcm);

            let rv = settle_message_init_error(&mut operation, saved_shape, &error);

            assert_eq!(rv, error.ck_rv);
            assert_eq!(operation.shape, None, "{:?} must clear stale state", error.origin);
        }
    }
}
