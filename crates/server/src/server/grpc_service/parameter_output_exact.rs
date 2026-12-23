use pkcs11_proxy_ng_proto::convert::message_effects::ParameterEffectCallMode;
use tonic::{Request, Response, Status};

use pkcs11_proxy_ng_backend::Pkcs11Backend;
use pkcs11_proxy_ng_proto::convert::message_effects::{MessageEffectContext, MessageEffects};
use pkcs11_proxy_ng_proto::convert::message_params::{
    MessageParameter, MessageParameterShape, validate_structured_wire_parameter,
};
use pkcs11_proxy_ng_proto::convert::output::{
    parameter_output_function_from_i32, parameter_roundtrip_spec_from_owned,
};
use pkcs11_proxy_ng_proto::version::{
    exact_effects_version_rejected, exact_output_effects_version_supported,
};
use pkcs11_proxy_ng_types::{
    CkFlags, CkInBuf, CkOutputBufferResult, CkOutputBufferSpec, CkParameterRoundtripResult,
    CkParameterRoundtripSpec, CkResult, CkRv, ParameterOutputFunction, SecretBytes,
};

use super::super::context_manager::{
    ClientContextId, MessageOperation, MessageOperationTransition,
};
use super::super::handle_map::VirtualHandle;
use super::service_utils::{
    ExactCompletion, check_sanitize, input_from_wire, resolve_session, spawn_backend_exact,
};

use crate::server::grpc_service::HandlerContext;

const MAX_EXACT_OUTPUT_BYTES: u64 = 512 * 1024 * 1024;

fn native_message_parameter_len(parameter: &MessageParameter) -> CkResult<u64> {
    match parameter {
        MessageParameter::GcmMessage(_) => {
            Ok(std::mem::size_of::<cryptoki_sys::CK_GCM_MESSAGE_PARAMS>() as u64)
        }
        MessageParameter::CcmMessage(_) => {
            Ok(std::mem::size_of::<cryptoki_sys::CK_CCM_MESSAGE_PARAMS>() as u64)
        }
        MessageParameter::SalaChacha(_) => {
            Ok(std::mem::size_of::<cryptoki_sys::CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS>() as u64)
        }
        // R4: opaque bytes carry no struct layout — the native footprint
        // is the byte length itself (mirrors T1's backend arm).
        MessageParameter::Raw(raw) => Ok(raw.len() as u64),
    }
}

fn parameter_ack_matches(
    result: &CkParameterRoundtripResult,
    spec: &CkParameterRoundtripSpec,
    expected_rv: CkRv,
) -> bool {
    result.ck_rv == expected_rv
        && result.returned_len == spec.buffer_len
        && result.value == spec.buffer_present.then(Vec::new).map(SecretBytes::new)
}

fn translate_parameter_ack(
    output: &CkOutputBufferResult,
    caller_spec: &CkParameterRoundtripSpec,
) -> CkParameterRoundtripResult {
    CkParameterRoundtripResult {
        ck_rv: output.ck_rv,
        returned_len: caller_spec.buffer_len,
        value: caller_spec.buffer_present.then(Vec::new).map(SecretBytes::new),
    }
}

fn message_parameter_has_null_positive(parameter: &MessageParameter) -> bool {
    match parameter {
        // R4 (S2-mandated): a v1-opaque param is a present buffer, not a
        // null-positive — it no longer takes the sanitize-gated AB path.
        // Legacy raw never reaches here (R3 rejects it at decode).
        MessageParameter::Raw(_) => false,
        MessageParameter::GcmMessage(params) => {
            params.iv_null_len.is_some_and(|len| len > 0)
                || params.tag_null_len.is_some_and(|len| len > 0)
        }
        MessageParameter::CcmMessage(params) => {
            params.nonce_null_len.is_some_and(|len| len > 0)
                || params.mac_null_len.is_some_and(|len| len > 0)
        }
        MessageParameter::SalaChacha(params) => {
            params.nonce_null_len.is_some_and(|len| len > 0)
                || params.tag_null_len.is_some_and(|len| len > 0)
        }
    }
}

pub(super) async fn parameter_output_exact(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::ParameterOutputExactRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::ParameterOutputExactResponse>, Status> {
    let started = std::time::Instant::now();
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let sanitize_inputs = ctx.sanitize_inputs;
    // T12: `ParameterOutputExactRequest` is `ZeroizeOnDrop`; take owned
    // fields out with `mem::take` instead of moving them.
    let mut req = request.into_inner();
    // W1-L5-04: compatibility-range gate, never an equality literal.
    if !exact_output_effects_version_supported(req.exact_output_effects_version) {
        return Err(exact_effects_version_rejected(req.exact_output_effects_version));
    }
    let ctx_id = ClientContextId(std::mem::take(&mut req.client_context_id));

    // Parse the function discriminator
    let function = match parameter_output_function_from_i32(req.function) {
        Some(f) => f,
        None => {
            // W1-C1-10: same as byte_output_exact — an unknown function id
            // carries an explicit CK_RV in both result carriers, never a
            // result-less response the shim cannot interpret.
            return Ok(Response::new(pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
                message_effects: None,
                authenticated_output: None,
                output_result: Some(pkcs11_proxy_ng_proto::OutputBufferResult {
                    apply_returned_len: Some(false),
                    ck_rv: CkRv::FUNCTION_NOT_SUPPORTED.0,
                    returned_len: 0,
                    value: None,
                }),
                parameter_result: Some(pkcs11_proxy_ng_proto::ParameterRoundtripResult {
                    ck_rv: CkRv::FUNCTION_NOT_SUPPORTED.0,
                    returned_len: 0,
                    value: None,
                }),
                message_parameter_out: None,
            }));
        }
    };

    let output_spec_present = req.output_spec.is_some();
    let parameter_spec_present = req.parameter_out_spec.is_some();

    // Build the output buffer spec
    let output_spec =
        req.output_spec.as_ref().map(CkOutputBufferSpec::from).unwrap_or(CkOutputBufferSpec {
            buffer_present: false,
            buffer_len: 0,
            length_pointer_null: false,
        });

    // Build the parameter roundtrip spec
    // T13: adopt through the shared owned entry point (identical field move;
    // `ParameterRoundtripSpec` is `ZeroizeOnDrop`, taken out with `mem::take`).
    let param_out_spec =
        req.parameter_out_spec.take().map(parameter_roundtrip_spec_from_owned).unwrap_or(
            CkParameterRoundtripSpec { buffer_present: false, buffer_len: 0, value: None },
        );

    let input_data = SecretBytes::new(std::mem::take(&mut req.input_data));
    let input_data_null_len = req.input_data_null_len;
    let associated_data = SecretBytes::new(std::mem::take(&mut req.associated_data));
    let associated_data_null_len = req.associated_data_null_len;
    let parameter = SecretBytes::new(std::mem::take(&mut req.parameter));
    let flags = CkFlags(req.flags as u64);

    match function {
        ParameterOutputFunction::WrapKeyAuthenticated => {
            let outcome = async {
                let p = match super::key_ops::wrap_preparation::prepare_wrap(
                    ctx,
                    &ctx_id,
                    req.session_handle,
                    req.wrapping_key_handle,
                    req.key_handle,
                    std::mem::take(&mut req.mechanism),
                )
                .await?
                {
                    Ok(p) => p,
                    Err(rv) => return Ok(Err(rv)),
                };
                if let Err(rv) = check_sanitize(sanitize_inputs, associated_data_null_len) {
                    return Ok(Err(rv));
                }
                use pkcs11_proxy_ng_proto::convert::authenticated::{
                    decode_parameters, legacy_parameter_supported,
                };
                let typed = match req.authenticated_parameters.as_ref() {
                    Some(envelope) => {
                        if !parameter.is_empty()
                            || param_out_spec.value.is_some()
                            || req.message_parameter.is_some()
                        {
                            return Ok(Err(CkRv::MECHANISM_PARAM_INVALID));
                        }
                        match decode_parameters(p.mechanism.mechanism(), envelope) {
                            Ok(parameter) => Some(parameter),
                            Err(rv) => return Ok(Err(rv)),
                        }
                    }
                    None if legacy_parameter_supported(p.mechanism.mechanism()) => None,
                    None => return Ok(Err(CkRv::FUNCTION_NOT_SUPPORTED)),
                };
                let backend = backend_ref.clone();
                // R20: p.mechanism arrives sanitized from prepare_wrap (the
                // single wrap funnel) — no downstream re-check before the
                // backend call.
                spawn_backend_exact(move || {
                    associated_data.expose(|aad_raw| {
                        if let Some(parameter) = typed {
                            let completion = ExactCompletion::capture(
                                backend.wrap_key_authenticated_exact_typed(
                                    p.session,
                                    &p.mechanism,
                                    parameter.as_ref(),
                                    p.wrapping_key,
                                    p.key,
                                    input_from_wire(aad_raw, associated_data_null_len),
                                    &output_spec,
                                ),
                            );
                            completion.map_result(|result| {
                                let (output, typed_output) = result?;
                                if typed_output
                                    .validate_exact_for(
                                        p.mechanism.mechanism(),
                                        parameter.as_ref(),
                                        output.ck_rv,
                                        ParameterEffectCallMode::from_output_spec(&output_spec),
                                    )
                                    .is_err()
                                {
                                    tracing::warn!(
                                        provider_rv = output.ck_rv.0,
                                        "native exact authenticated parameter contract violation"
                                    );
                                    // W1-L3-05: DEVICE_ERROR is the unified exact-output
                                    // violation RV (see validate_for); the shim keys its
                                    // ambiguity handling off this value.
                                    return Err(CkRv::DEVICE_ERROR);
                                }
                                let ack = CkParameterRoundtripResult {
                                    ck_rv: output.ck_rv,
                                    returned_len: 0,
                                    value: None,
                                };
                                Ok((
                                output,
                                ack,
                                Some(
                                    pkcs11_proxy_ng_proto::AuthenticatedMechanismOutput::try_from(
                                        &typed_output,
                                    )?,
                                ),
                            ))
                            })
                        } else {
                            ExactCompletion::capture(
                                backend
                                    .wrap_key_authenticated_exact(
                                        p.session,
                                        &p.mechanism,
                                        p.wrapping_key,
                                        p.key,
                                        input_from_wire(aad_raw, associated_data_null_len),
                                        &output_spec,
                                        &param_out_spec,
                                    )
                                    .map(|(output, parameter)| (output, parameter, None)),
                            )
                        }
                    })
                })
                .await
            }
            .await;
            let result = super::audit_events::audit_key_outcome(
                ctx,
                &ctx_id,
                "C_WrapKeyAuthenticated",
                req.session_handle,
                started,
                outcome,
                |(output, _, _)| output.ck_rv,
            )?;
            Ok(Response::new(match result {
                Ok((output, parameter, authenticated_output)) => {
                    pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
                        message_effects: None,
                        output_result: Some((&output).into()),
                        parameter_result: Some((&parameter).into()),
                        message_parameter_out: None,
                        authenticated_output,
                    }
                }
                Err(rv) => error_response(rv),
            }))
        }

        // Canonical Encrypt/Decrypt one-shot and Next paths. Their active Init
        // state selects the only legal structured shape before provider access.
        ParameterOutputFunction::EncryptMessage
        | ParameterOutputFunction::DecryptMessage
        | ParameterOutputFunction::EncryptMessageNext
        | ParameterOutputFunction::DecryptMessageNext => {
            let operation_kind = match function {
                ParameterOutputFunction::EncryptMessage
                | ParameterOutputFunction::EncryptMessageNext => MessageOperation::Encrypt,
                ParameterOutputFunction::DecryptMessage
                | ParameterOutputFunction::DecryptMessageNext => MessageOperation::Decrypt,
                _ => unreachable!(),
            };
            // S1 defect 4: with sanitize on, AB-yielding request-shape
            // gates run before session resolution, so malformed
            // requests yield ARGUMENTS_BAD (matching the observed
            // native provider order, args-before-session) regardless
            // of session validity. Default path keeps SHI-first per
            // spec §5.1.7 precedence (5.1.2 beats 5.1.6); matching
            // provider order there would need an ADR-0010 contract
            // amendment (see the scope pin test below).
            // Flipped pairs, all AB-beats-X (structurally entailed by the
            // hoist): sanitize vs session (the defect, forced); sanitize vs
            // MPI-spec in both arms (double-malformation only; AB is the
            // natural direct NULL-deref answer, MPI-spec is proxy-side);
            // sanitize vs ONI in Sign (intended alignment with Encrypt's
            // pre-existing order); residual param_out/null-positive-msg
            // gates vs session, MPI-spec, ONI, shape (same defect, same RV,
            // forced). Unflipped: MPI-spec/ONI vs session, and all same-RV
            // orders. Wire-parse failures defer below the lock.
            if let Err(rv) = check_sanitize(sanitize_inputs, associated_data_null_len) {
                return Ok(Response::new(error_response(rv)));
            }
            if let Err(rv) = check_sanitize(sanitize_inputs, input_data_null_len) {
                return Ok(Response::new(error_response(rv)));
            }
            // S1D4 fix round 1: the residual pure-shape AB predicates hoisted
            // alongside sanitize (neither touches operation state). A
            // NULL/nonzero param_out is malformed with or without a
            // structured parameter; a null-positive message parameter takes
            // this path only when wire parsing succeeds, so parse failures
            // still defer to the below-lock flow (session-beats-MPI).
            if sanitize_inputs && !param_out_spec.buffer_present && param_out_spec.buffer_len > 0 {
                return Ok(Response::new(error_response(CkRv::ARGUMENTS_BAD)));
            }
            if sanitize_inputs
                && req.message_parameter.as_ref().is_some_and(|wire| {
                    validate_structured_wire_parameter(wire)
                        .and_then(|()| MessageParameter::try_from(wire))
                        .is_ok_and(|parameter| message_parameter_has_null_positive(&parameter))
                })
            {
                return Ok(Response::new(error_response(CkRv::ARGUMENTS_BAD)));
            }
            let operation_lock = match ctx_mgr
                .message_operation_lock(&ctx_id, VirtualHandle(req.session_handle), operation_kind)
                .await
            {
                Ok(lock) => lock,
                Err(error) => {
                    return Ok(Response::new(error_response(error)));
                }
            };
            let operation = operation_lock.lock_owned().await;
            let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
                Ok(s) => s,
                Err(error) => {
                    return Ok(Response::new(error_response(error)));
                }
            };

            if !output_spec_present
                || !parameter_spec_present
                || output_spec.buffer_len > MAX_EXACT_OUTPUT_BYTES
                || !parameter.is_empty()
                || param_out_spec.value.is_some()
            {
                return Ok(Response::new(error_response(CkRv::MECHANISM_PARAM_INVALID)));
            }

            let installed_shape = match operation.shape {
                Some(shape) => shape,
                None => {
                    return Ok(Response::new(error_response(CkRv::OPERATION_NOT_INITIALIZED)));
                }
            };
            let msg_param = match req
                .message_parameter
                .as_ref()
                .map(|parameter| {
                    validate_structured_wire_parameter(parameter)?;
                    MessageParameter::try_from(parameter)
                })
                .transpose()
            {
                Ok(parameter) => parameter,
                Err(error) => return Ok(Response::new(error_response(error))),
            };
            let provider_spec = match (installed_shape, msg_param.as_ref()) {
                (_, None) => {
                    if param_out_spec.buffer_present && param_out_spec.buffer_len > 0 {
                        return Ok(Response::new(error_response(CkRv::MECHANISM_PARAM_INVALID)));
                    }
                    if sanitize_inputs
                        && !param_out_spec.buffer_present
                        && param_out_spec.buffer_len > 0
                    {
                        return Ok(Response::new(error_response(CkRv::ARGUMENTS_BAD)));
                    }
                    param_out_spec.clone()
                }
                // R4: no Unmodeled carve-out — (Unmodeled, Raw) is the
                // v1-opaque representation and flows through the generic
                // shape-validated arm below (any other Unmodeled pairing
                // still fails `validate_structured_shape` with MPI).
                (shape, Some(parameter)) => {
                    if parameter.validate_structured_shape(shape).is_err()
                        || !param_out_spec.buffer_present
                        || param_out_spec.buffer_len == 0
                    {
                        return Ok(Response::new(error_response(CkRv::MECHANISM_PARAM_INVALID)));
                    }
                    if sanitize_inputs && message_parameter_has_null_positive(parameter) {
                        return Ok(Response::new(error_response(CkRv::ARGUMENTS_BAD)));
                    }
                    CkParameterRoundtripSpec {
                        buffer_present: true,
                        buffer_len: match native_message_parameter_len(parameter) {
                            Ok(len) => len,
                            Err(error) => return Ok(Response::new(error_response(error))),
                        },
                        value: None,
                    }
                }
            };

            let backend = backend_ref.clone();
            let mut transition = MessageOperationTransition::begin(operation);
            let result = if let Some(mp) = msg_param {
                let request_parameter = mp.clone();
                let result = spawn_backend_exact(move || {
                    associated_data.expose(|aad_raw| {
                        input_data.expose(|in_raw| {
                            transition.mark_started();
                            let provider_result = match function {
                                ParameterOutputFunction::EncryptMessage
                                | ParameterOutputFunction::DecryptMessage => {
                                    dispatch_message_oneshot_msg(
                                        function,
                                        &*backend,
                                        session,
                                        &mp,
                                        input_from_wire(aad_raw, associated_data_null_len),
                                        input_from_wire(in_raw, input_data_null_len),
                                        &output_spec,
                                        &provider_spec,
                                    )
                                }
                                ParameterOutputFunction::EncryptMessageNext
                                | ParameterOutputFunction::DecryptMessageNext => {
                                    dispatch_message_next_msg(
                                        function,
                                        &*backend,
                                        session,
                                        &mp,
                                        input_from_wire(in_raw, input_data_null_len),
                                        flags,
                                        &output_spec,
                                        &provider_spec,
                                    )
                                }
                                _ => unreachable!(),
                            };
                            ExactCompletion::capture(provider_result).map_result(
                                |provider_result| match provider_result {
                                    Ok((output, parameter_result, returned_parameter))
                                        if parameter_ack_matches(
                                            &parameter_result,
                                            &provider_spec,
                                            output.ck_rv,
                                        ) && returned_parameter
                                            .validate_for(
                                                &request_parameter,
                                                MessageEffectContext {
                                                    mode: ParameterEffectCallMode::from_output_spec(
                                                        &output_spec,
                                                    ),
                                                    encrypt: matches!(
                                                function,
                                                ParameterOutputFunction::EncryptMessage
                                                    | ParameterOutputFunction::EncryptMessageNext
                                            ),
                                                    generated_stage: matches!(
                                                function,
                                                ParameterOutputFunction::EncryptMessage
                                                    | ParameterOutputFunction::DecryptMessage
                                            ),
                                                    auth_stage: matches!(
                                                function,
                                                ParameterOutputFunction::EncryptMessage
                                                    | ParameterOutputFunction::DecryptMessage
                                            ) || flags.0
                                                        & cryptoki_sys::CKF_END_OF_MESSAGE as u64
                                                        != 0,
                                                    rv: output.ck_rv,
                                                },
                                            )
                                            .is_ok() =>
                                    {
                                        let response_parameter = returned_parameter;
                                        let caller_ack =
                                            translate_parameter_ack(&output, &param_out_spec);
                                        let outcome = if output.ck_rv == CkRv::OK {
                                            Ok(())
                                        } else {
                                            Err(output.ck_rv)
                                        };
                                        transition.settle(&outcome, Some(installed_shape));
                                        Ok((output, caller_ack, response_parameter))
                                    }
                                    Ok((output, _, _)) => {
                                        tracing::warn!(
                                            provider_rv = output.ck_rv.0,
                                            "native exact parameter contract violation"
                                        );
                                        transition.settle_ambiguous();
                                        // W1-L3-05: unified violation RV (see validate_for).
                                        Err(CkRv::DEVICE_ERROR)
                                    }
                                    Err(error) => {
                                        let outcome: CkResult<()> = Err(error);
                                        transition.settle(&outcome, Some(installed_shape));
                                        Err(error)
                                    }
                                },
                            )
                        })
                    })
                })
                .await?;
                return Ok(Response::new(result_to_proto_msg(result)));
            } else {
                spawn_backend_exact(move || {
                    parameter.expose(|p_raw| {
                        associated_data.expose(|aad_raw| {
                            input_data.expose(|in_raw| {
                                transition.mark_started();
                                let provider_result = match function {
                                    ParameterOutputFunction::EncryptMessage
                                    | ParameterOutputFunction::DecryptMessage => {
                                        dispatch_message_oneshot(
                                            function,
                                            &*backend,
                                            session,
                                            p_raw,
                                            input_from_wire(aad_raw, associated_data_null_len),
                                            input_from_wire(in_raw, input_data_null_len),
                                            &output_spec,
                                            &provider_spec,
                                        )
                                    }
                                    ParameterOutputFunction::EncryptMessageNext
                                    | ParameterOutputFunction::DecryptMessageNext => {
                                        dispatch_message_next(
                                            function,
                                            &*backend,
                                            session,
                                            p_raw,
                                            input_from_wire(in_raw, input_data_null_len),
                                            flags,
                                            &output_spec,
                                            &provider_spec,
                                        )
                                    }
                                    _ => unreachable!(),
                                };
                                ExactCompletion::capture(provider_result).map_result(
                                    |provider_result| match provider_result {
                                        Ok((output, parameter_result))
                                            if parameter_ack_matches(
                                                &parameter_result,
                                                &provider_spec,
                                                output.ck_rv,
                                            ) =>
                                        {
                                            let outcome = if output.ck_rv == CkRv::OK {
                                                Ok(())
                                            } else {
                                                Err(output.ck_rv)
                                            };
                                            transition.settle(&outcome, Some(installed_shape));
                                            Ok((output, parameter_result))
                                        }
                                        Ok(_) => {
                                            transition.settle_ambiguous();
                                            // W1-L3-05: unified violation RV (see validate_for).
                                            Err(CkRv::DEVICE_ERROR)
                                        }
                                        Err(error) => {
                                            let outcome: CkResult<()> = Err(error);
                                            transition.settle(&outcome, Some(installed_shape));
                                            Err(error)
                                        }
                                    },
                                )
                            })
                        })
                    })
                })
                .await?
            };
            Ok(Response::new(result_to_proto(result)))
        }

        // Sign remains empty-only; structured or materialized parameters are
        // rejected before the backend. The zero-length pointer class is kept.
        ParameterOutputFunction::SignMessage | ParameterOutputFunction::SignMessageNext => {
            // S1 defect 4: with sanitize on, request-shape validation
            // precedes session resolution (as in the Encrypt/Decrypt arm
            // above), so a malformed request yields ARGUMENTS_BAD
            // (matching the observed native provider order) regardless
            // of session validity instead of SESSION_HANDLE_INVALID.
            // Default path keeps SHI-first per spec §5.1.7.
            if let Err(rv) = check_sanitize(sanitize_inputs, input_data_null_len) {
                return Ok(Response::new(error_response(rv)));
            }
            let operation_lock = match ctx_mgr
                .message_operation_lock(
                    &ctx_id,
                    VirtualHandle(req.session_handle),
                    MessageOperation::Sign,
                )
                .await
            {
                Ok(lock) => lock,
                Err(error) => {
                    return Ok(Response::new(error_response(error)));
                }
            };
            let operation = operation_lock.lock_owned().await;
            if !output_spec_present
                || !parameter_spec_present
                || output_spec.buffer_len > MAX_EXACT_OUTPUT_BYTES
                || !parameter.is_empty()
                || req.message_parameter.is_some()
                || param_out_spec.value.is_some()
                || param_out_spec.buffer_len > 0
            {
                return Ok(Response::new(error_response(CkRv::MECHANISM_PARAM_INVALID)));
            }
            let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
                Ok(session) => session,
                Err(error) => return Ok(Response::new(error_response(error))),
            };
            if operation.shape.is_none() {
                return Ok(Response::new(error_response(CkRv::OPERATION_NOT_INITIALIZED)));
            }
            let backend = backend_ref.clone();
            let mut transition = MessageOperationTransition::begin(operation);
            let result = spawn_backend_exact(move || {
                parameter.expose(|p_raw| {
                    associated_data.expose(|aad_raw| {
                        input_data.expose(|in_raw| {
                            transition.mark_started();
                            let provider_result = match function {
                                ParameterOutputFunction::SignMessage => dispatch_message_oneshot(
                                    function,
                                    &*backend,
                                    session,
                                    p_raw,
                                    input_from_wire(aad_raw, associated_data_null_len),
                                    input_from_wire(in_raw, input_data_null_len),
                                    &output_spec,
                                    &param_out_spec,
                                ),
                                ParameterOutputFunction::SignMessageNext => dispatch_message_next(
                                    function,
                                    &*backend,
                                    session,
                                    p_raw,
                                    input_from_wire(in_raw, input_data_null_len),
                                    flags,
                                    &output_spec,
                                    &param_out_spec,
                                ),
                                _ => unreachable!(),
                            };
                            ExactCompletion::capture(provider_result).map_result(
                                |provider_result| match provider_result {
                                    Ok((output, parameter_result))
                                        if parameter_ack_matches(
                                            &parameter_result,
                                            &param_out_spec,
                                            output.ck_rv,
                                        ) =>
                                    {
                                        let outcome = if output.ck_rv == CkRv::OK {
                                            Ok(())
                                        } else {
                                            Err(output.ck_rv)
                                        };
                                        transition.settle(
                                            &outcome,
                                            Some(MessageParameterShape::Unmodeled),
                                        );
                                        Ok((output, parameter_result))
                                    }
                                    Ok(_) => {
                                        transition.settle_ambiguous();
                                        // W1-L3-05: unified violation RV (see validate_for).
                                        Err(CkRv::DEVICE_ERROR)
                                    }
                                    Err(error) => {
                                        let outcome: CkResult<()> = Err(error);
                                        transition.settle(
                                            &outcome,
                                            Some(MessageParameterShape::Unmodeled),
                                        );
                                        Err(error)
                                    }
                                },
                            )
                        })
                    })
                })
            })
            .await?;
            Ok(Response::new(result_to_proto(result)))
        }
    }
}

fn dispatch_message_oneshot(
    function: ParameterOutputFunction,
    backend: &dyn Pkcs11Backend,
    session: pkcs11_proxy_ng_types::CkSessionHandle,
    parameter: &[u8],
    associated_data: CkInBuf<'_>,
    input_data: CkInBuf<'_>,
    output_spec: &CkOutputBufferSpec,
    param_out_spec: &CkParameterRoundtripSpec,
) -> pkcs11_proxy_ng_types::CkResult<(
    pkcs11_proxy_ng_types::CkOutputBufferResult,
    pkcs11_proxy_ng_types::CkParameterRoundtripResult,
)> {
    match function {
        ParameterOutputFunction::EncryptMessage => backend.encrypt_message_exact(
            session,
            parameter,
            associated_data,
            input_data,
            output_spec,
            param_out_spec,
        ),
        ParameterOutputFunction::DecryptMessage => backend.decrypt_message_exact(
            session,
            parameter,
            associated_data,
            input_data,
            output_spec,
            param_out_spec,
        ),
        ParameterOutputFunction::SignMessage => {
            backend.sign_message_exact(session, parameter, input_data, output_spec, param_out_spec)
        }
        // Defensive: parent dispatch routes only matching variants here; a future
        // variant added without updating the parent would otherwise panic across
        // the gRPC boundary. Return CKR_FUNCTION_NOT_SUPPORTED instead.
        _ => Err(pkcs11_proxy_ng_types::CkRv::FUNCTION_NOT_SUPPORTED),
    }
}

fn dispatch_message_next(
    function: ParameterOutputFunction,
    backend: &dyn Pkcs11Backend,
    session: pkcs11_proxy_ng_types::CkSessionHandle,
    parameter: &[u8],
    input_data: CkInBuf<'_>,
    flags: CkFlags,
    output_spec: &CkOutputBufferSpec,
    param_out_spec: &CkParameterRoundtripSpec,
) -> pkcs11_proxy_ng_types::CkResult<(
    pkcs11_proxy_ng_types::CkOutputBufferResult,
    pkcs11_proxy_ng_types::CkParameterRoundtripResult,
)> {
    match function {
        ParameterOutputFunction::EncryptMessageNext => backend.encrypt_message_next_exact(
            session,
            parameter,
            input_data,
            flags,
            output_spec,
            param_out_spec,
        ),
        ParameterOutputFunction::DecryptMessageNext => backend.decrypt_message_next_exact(
            session,
            parameter,
            input_data,
            flags,
            output_spec,
            param_out_spec,
        ),
        ParameterOutputFunction::SignMessageNext => backend.sign_message_next_exact(
            session,
            parameter,
            input_data,
            output_spec,
            param_out_spec,
        ),
        // Defensive: see `dispatch_message_oneshot` for rationale.
        _ => Err(pkcs11_proxy_ng_types::CkRv::FUNCTION_NOT_SUPPORTED),
    }
}

fn dispatch_message_oneshot_msg(
    function: ParameterOutputFunction,
    backend: &dyn Pkcs11Backend,
    session: pkcs11_proxy_ng_types::CkSessionHandle,
    msg_param: &pkcs11_proxy_ng_proto::convert::message_params::MessageParameter,
    associated_data: CkInBuf<'_>,
    input_data: CkInBuf<'_>,
    output_spec: &CkOutputBufferSpec,
    provider_spec: &CkParameterRoundtripSpec,
) -> pkcs11_proxy_ng_types::CkResult<(
    pkcs11_proxy_ng_types::CkOutputBufferResult,
    pkcs11_proxy_ng_types::CkParameterRoundtripResult,
    MessageEffects,
)> {
    match function {
        ParameterOutputFunction::EncryptMessage => backend.encrypt_message_exact_msg(
            session,
            msg_param,
            associated_data,
            input_data,
            output_spec,
            provider_spec,
        ),
        ParameterOutputFunction::DecryptMessage => backend.decrypt_message_exact_msg(
            session,
            msg_param,
            associated_data,
            input_data,
            output_spec,
            provider_spec,
        ),
        ParameterOutputFunction::SignMessage => Err(CkRv::FUNCTION_NOT_SUPPORTED),
        // Defensive: parent dispatch routes only matching variants here; a future
        // variant added without updating the parent would otherwise panic across
        // the gRPC boundary. Return CKR_FUNCTION_NOT_SUPPORTED instead.
        _ => Err(pkcs11_proxy_ng_types::CkRv::FUNCTION_NOT_SUPPORTED),
    }
}

fn dispatch_message_next_msg(
    function: ParameterOutputFunction,
    backend: &dyn Pkcs11Backend,
    session: pkcs11_proxy_ng_types::CkSessionHandle,
    msg_param: &pkcs11_proxy_ng_proto::convert::message_params::MessageParameter,
    input_data: CkInBuf<'_>,
    flags: CkFlags,
    output_spec: &CkOutputBufferSpec,
    provider_spec: &CkParameterRoundtripSpec,
) -> pkcs11_proxy_ng_types::CkResult<(
    pkcs11_proxy_ng_types::CkOutputBufferResult,
    pkcs11_proxy_ng_types::CkParameterRoundtripResult,
    MessageEffects,
)> {
    match function {
        ParameterOutputFunction::EncryptMessageNext => backend.encrypt_message_next_exact_msg(
            session,
            msg_param,
            input_data,
            flags,
            output_spec,
            provider_spec,
        ),
        ParameterOutputFunction::DecryptMessageNext => backend.decrypt_message_next_exact_msg(
            session,
            msg_param,
            input_data,
            flags,
            output_spec,
            provider_spec,
        ),
        ParameterOutputFunction::SignMessageNext => Err(CkRv::FUNCTION_NOT_SUPPORTED),
        // Defensive: see `dispatch_message_oneshot` for rationale.
        _ => Err(pkcs11_proxy_ng_types::CkRv::FUNCTION_NOT_SUPPORTED),
    }
}

fn result_to_proto_msg(
    result: pkcs11_proxy_ng_types::CkResult<(
        pkcs11_proxy_ng_types::CkOutputBufferResult,
        pkcs11_proxy_ng_types::CkParameterRoundtripResult,
        MessageEffects,
    )>,
) -> pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
    match result {
        Ok((output, parameter, msg_param)) => {
            let effects = match pkcs11_proxy_ng_proto::MessageParameterEffects::try_from(&msg_param)
            {
                Ok(effects) => effects,
                Err(rv) => return error_response(rv),
            };
            pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
                message_effects: Some(effects),
                authenticated_output: None,
                output_result: Some(pkcs11_proxy_ng_proto::OutputBufferResult::from(&output)),
                parameter_result: Some(pkcs11_proxy_ng_proto::ParameterRoundtripResult::from(
                    &parameter,
                )),
                message_parameter_out: None,
            }
        }
        Err(error) => pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
            message_effects: None,
            authenticated_output: None,
            output_result: Some(pkcs11_proxy_ng_proto::OutputBufferResult {
                apply_returned_len: Some(false),
                ck_rv: error.0,
                returned_len: 0,
                value: None,
            }),
            parameter_result: Some(pkcs11_proxy_ng_proto::ParameterRoundtripResult {
                ck_rv: error.0,
                returned_len: 0,
                value: None,
            }),
            message_parameter_out: None,
        },
    }
}

fn result_to_proto(
    result: pkcs11_proxy_ng_types::CkResult<(
        pkcs11_proxy_ng_types::CkOutputBufferResult,
        pkcs11_proxy_ng_types::CkParameterRoundtripResult,
    )>,
) -> pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
    match result {
        Ok((output, param)) => pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
            message_effects: None,
            authenticated_output: None,
            output_result: Some(pkcs11_proxy_ng_proto::OutputBufferResult::from(&output)),
            parameter_result: Some(pkcs11_proxy_ng_proto::ParameterRoundtripResult::from(&param)),
            message_parameter_out: None,
        },
        Err(error) => pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
            message_effects: None,
            authenticated_output: None,
            output_result: Some(pkcs11_proxy_ng_proto::OutputBufferResult {
                apply_returned_len: Some(false),
                ck_rv: error.0,
                returned_len: 0,
                value: None,
            }),
            parameter_result: Some(pkcs11_proxy_ng_proto::ParameterRoundtripResult {
                ck_rv: error.0,
                returned_len: 0,
                value: None,
            }),
            message_parameter_out: None,
        },
    }
}

fn error_response(
    error: pkcs11_proxy_ng_types::CkRv,
) -> pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
    pkcs11_proxy_ng_proto::ParameterOutputExactResponse {
        message_effects: None,
        authenticated_output: None,
        output_result: Some(pkcs11_proxy_ng_proto::OutputBufferResult {
            apply_returned_len: Some(false),
            ck_rv: error.0,
            returned_len: 0,
            value: None,
        }),
        parameter_result: Some(pkcs11_proxy_ng_proto::ParameterRoundtripResult {
            ck_rv: error.0,
            returned_len: 0,
            value: None,
        }),
        message_parameter_out: None,
    }
}

#[cfg(test)]
mod ambiguity_tests {
    use super::*;
    use crate::server::context_manager::ContextManager;
    use crate::server::grpc_service::service_utils::{
        register_session_handle, register_session_object_handle,
    };
    use crate::server::handle_map::Moment;
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    use pkcs11_proxy_ng_proto::convert::message_params::GcmMessageParams;
    use pkcs11_proxy_ng_types::{CkMechanismType, CkSessionFlags, CkSlotId};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn missing_output_length_is_forwarded_to_parameter_output_backend_once() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend_session =
            mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let wrapping_key = mock.create_object(backend_session, Some(&[])).unwrap();
        let key = mock.create_object(backend_session, Some(&[])).unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let virtual_session = register_session_handle(
            &manager,
            &context_id,
            backend_session,
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        )
        .await
        .unwrap();
        let virtual_session = VirtualHandle(virtual_session);
        let virtual_wrapping_key = register_session_object_handle(
            &manager,
            &context_id,
            virtual_session,
            wrapping_key,
            false,
            None,
            Moment::now(),
        )
        .await;
        let virtual_key = register_session_object_handle(
            &manager,
            &context_id,
            virtual_session,
            key,
            false,
            None,
            Moment::now(),
        )
        .await;
        let before = mock.data_op_call_count();

        let response = parameter_output_exact(
            &HandlerContext::for_test(&manager, &backend),
            Request::new(pkcs11_proxy_ng_proto::ParameterOutputExactRequest {
                exact_output_effects_version: 1,
                authenticated_parameters: None,
                client_context_id: context_id.0.clone(),
                session_handle: virtual_session.0,
                function: pkcs11_proxy_ng_proto::convert::output::parameter_output_function_to_i32(
                    ParameterOutputFunction::WrapKeyAuthenticated,
                ),
                output_spec: Some(pkcs11_proxy_ng_proto::OutputBufferSpec {
                    buffer_present: true,
                    buffer_len: 0,
                    length_pointer_null: true,
                }),
                parameter_out_spec: Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                    buffer_present: false,
                    buffer_len: 0,
                    value: None,
                }),
                mechanism: Some(pkcs11_proxy_ng_proto::Mechanism {
                    mechanism_type: CkMechanismType::RSA_PKCS.0,
                    params: None,
                    parameter_encoding_version: 0,
                }),
                wrapping_key_handle: virtual_wrapping_key,
                key_handle: virtual_key,
                // T12: `ParameterOutputExactRequest` is `ZeroizeOnDrop`;
                // struct-update syntax is forbidden — all fields spelled out.
                input_data: Vec::new(),
                associated_data: Vec::new(),
                parameter: Vec::new(),
                flags: 0,
                message_parameter: None,
                input_data_null_len: None,
                associated_data_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        let output = response.output_result.unwrap();
        assert_eq!(output.ck_rv, CkRv::ARGUMENTS_BAD.0);
        // S1 defect 2 pin (fixed by the Option/apply refactor): a
        // daemon-generated error response must mark its zero length
        // non-applicable, so the shim never writes it back over caller memory.
        assert_eq!(output.apply_returned_len, Some(false));
        assert_eq!(output.returned_len, 0);
        assert_eq!(output.value, None);
        let parameter = response.parameter_result.unwrap();
        assert_eq!(parameter.ck_rv, CkRv::ARGUMENTS_BAD.0);
        assert_eq!(parameter.returned_len, 0);
        assert_eq!(parameter.value, None);
        assert_eq!(mock.data_op_call_count(), before + 1);
    }

    #[tokio::test]
    async fn malformed_post_provider_ack_returns_ambiguity_and_clears_server_shape() {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::AES_GCM]));
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let backend_session =
            mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let virtual_session = register_session_handle(
            &manager,
            &context_id,
            backend_session,
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        )
        .await
        .unwrap();
        let operation = manager
            .message_operation_lock(
                &context_id,
                VirtualHandle(virtual_session),
                MessageOperation::Encrypt,
            )
            .await
            .unwrap();
        operation.lock().await.shape = Some(MessageParameterShape::Gcm);

        let parameter = MessageParameter::GcmMessage(GcmMessageParams {
            iv: vec![0x11; 12],
            iv_null_len: None,
            iv_fixed_bits: 96,
            iv_generator: 0,
            tag: vec![0; 16],
            tag_null_len: None,
            tag_bits: 128,
        });
        let provider_len = native_message_parameter_len(&parameter).unwrap();
        mock.set_next_message_parameter_ack(CkParameterRoundtripResult {
            ck_rv: CkRv::OK,
            returned_len: provider_len + 1,
            value: Some(Vec::new().into()),
        });
        let calls_before = mock.message_parameter_call_count();
        let response = parameter_output_exact(
            &HandlerContext::for_test(&manager, &backend),
            Request::new(pkcs11_proxy_ng_proto::ParameterOutputExactRequest {
                exact_output_effects_version: 1,
                authenticated_parameters: None,
                client_context_id: context_id.0.clone(),
                session_handle: virtual_session,
                function: pkcs11_proxy_ng_proto::convert::output::parameter_output_function_to_i32(
                    ParameterOutputFunction::EncryptMessage,
                ),
                output_spec: Some(pkcs11_proxy_ng_proto::OutputBufferSpec {
                    buffer_present: true,
                    buffer_len: 8,
                    length_pointer_null: false,
                }),
                input_data: vec![0x22; 8],
                associated_data: Vec::new(),
                parameter: Vec::new(),
                parameter_out_spec: Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                    buffer_present: true,
                    buffer_len: provider_len,
                    value: None,
                }),
                flags: 0,
                mechanism: None,
                wrapping_key_handle: 0,
                key_handle: 0,
                message_parameter: Some((&parameter).into()),
                input_data_null_len: None,
                associated_data_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        let output = response.output_result.unwrap();
        assert_eq!(
            output.ck_rv,
            CkRv::DEVICE_ERROR.0,
            "W1-L3-05: post-provider contract failure fails closed with DEVICE_ERROR, \
             the unified exact-output violation RV shared with validate_for",
        );
        // S1 defect 2 pin (fixed by the Option/apply refactor): the
        // `result_to_proto_msg` Err arm must mark its zero length
        // non-applicable, so the shim never writes it back over caller memory.
        assert_eq!(output.apply_returned_len, Some(false));
        assert_eq!(output.returned_len, 0);
        assert_eq!(output.value, None);
        assert_eq!(mock.message_parameter_call_count(), calls_before + 1);
        assert_eq!(operation.lock().await.shape, None);

        // S1 defect 2 pin (fixed by the Option/apply refactor): the
        // `result_to_proto` Err arm (raw message path, no structured
        // parameter) must carry the same non-applicable zero length. A NULL
        // input with non-zero claimed length passes the disabled sanitize
        // gate and fails in the backend (`resolve_input`), proving the error
        // travels the post-backend Err arm rather than `error_response`.
        operation.lock().await.shape = Some(MessageParameterShape::Unmodeled);
        let raw_calls_before = mock.message_parameter_call_count();
        let raw_response = parameter_output_exact(
            &HandlerContext::for_test(&manager, &backend),
            Request::new(pkcs11_proxy_ng_proto::ParameterOutputExactRequest {
                exact_output_effects_version: 1,
                authenticated_parameters: None,
                client_context_id: context_id.0.clone(),
                session_handle: virtual_session,
                function: pkcs11_proxy_ng_proto::convert::output::parameter_output_function_to_i32(
                    ParameterOutputFunction::EncryptMessage,
                ),
                output_spec: Some(pkcs11_proxy_ng_proto::OutputBufferSpec {
                    buffer_present: true,
                    buffer_len: 8,
                    length_pointer_null: false,
                }),
                input_data: Vec::new(),
                associated_data: Vec::new(),
                parameter: Vec::new(),
                parameter_out_spec: Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                    buffer_present: false,
                    buffer_len: 0,
                    value: None,
                }),
                flags: 0,
                mechanism: None,
                wrapping_key_handle: 0,
                key_handle: 0,
                message_parameter: None,
                input_data_null_len: Some(8),
                associated_data_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let raw_output = raw_response.output_result.unwrap();
        assert_eq!(raw_output.ck_rv, CkRv::ARGUMENTS_BAD.0);
        assert_eq!(raw_output.apply_returned_len, Some(false));
        assert_eq!(raw_output.returned_len, 0);
        assert_eq!(raw_output.value, None);
        assert_eq!(mock.message_parameter_call_count(), raw_calls_before + 1);
    }

    /// W1-C1-10: an unknown parameter-output function id must yield a
    /// response carrying an explicit CK_RV — never a result-less response.
    #[tokio::test]
    async fn unknown_function_returns_explicit_ck_rv() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));

        let resp = parameter_output_exact(
            &HandlerContext::for_test(&ctx_mgr, &backend),
            // T12: `ParameterOutputExactRequest` is `ZeroizeOnDrop`;
            // struct-update syntax is forbidden — all fields spelled out.
            Request::new(pkcs11_proxy_ng_proto::ParameterOutputExactRequest {
                exact_output_effects_version: 1,
                function: 9999,
                authenticated_parameters: None,
                client_context_id: String::new(),
                session_handle: 0,
                output_spec: None,
                input_data: Vec::new(),
                associated_data: Vec::new(),
                parameter: Vec::new(),
                parameter_out_spec: None,
                flags: 0,
                mechanism: None,
                wrapping_key_handle: 0,
                key_handle: 0,
                message_parameter: None,
                input_data_null_len: None,
                associated_data_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        let output = resp.output_result.expect("unknown function must still carry a ck_rv");
        assert_eq!(output.ck_rv, CkRv::FUNCTION_NOT_SUPPORTED.0);
        // S1 defect 2 pin (fixed by the Option/apply refactor): the
        // unknown-function arm must mark its zero length non-applicable, so
        // the shim never writes it back over caller memory.
        assert_eq!(output.apply_returned_len, Some(false));
        assert_eq!(output.returned_len, 0);
        assert_eq!(output.value, None);
        let parameter =
            resp.parameter_result.expect("parameter result must be present with the ck_rv");
        assert_eq!(parameter.ck_rv, CkRv::FUNCTION_NOT_SUPPORTED.0);

        // S1 defect 2 pin (fixed by the Option/apply refactor): the shared
        // `error_response` helper for pre-backend rejections must carry the
        // same non-applicable zero length. A valid function id with an
        // unresolvable context reaches it via the operation-lock failure.
        let rejected = parameter_output_exact(
            &HandlerContext::for_test(&ctx_mgr, &backend),
            // T12: `ParameterOutputExactRequest` is `ZeroizeOnDrop`;
            // struct-update syntax is forbidden — all fields spelled out.
            Request::new(pkcs11_proxy_ng_proto::ParameterOutputExactRequest {
                exact_output_effects_version: 1,
                function: pkcs11_proxy_ng_proto::convert::output::parameter_output_function_to_i32(
                    ParameterOutputFunction::EncryptMessage,
                ),
                authenticated_parameters: None,
                client_context_id: String::new(),
                session_handle: 0,
                output_spec: None,
                input_data: Vec::new(),
                associated_data: Vec::new(),
                parameter: Vec::new(),
                parameter_out_spec: None,
                flags: 0,
                mechanism: None,
                wrapping_key_handle: 0,
                key_handle: 0,
                message_parameter: None,
                input_data_null_len: None,
                associated_data_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let rejected_output =
            rejected.output_result.expect("pre-backend rejection must still carry a ck_rv");
        assert_eq!(rejected_output.ck_rv, CkRv::CRYPTOKI_NOT_INITIALIZED.0);
        assert_eq!(rejected_output.apply_returned_len, Some(false));
        assert_eq!(rejected_output.returned_len, 0);
        assert_eq!(rejected_output.value, None);
    }

    /// S1 defect 4: build a well-shaped exact message request except for the
    /// caller-supplied NULL/nonzero input encodings. The T12 `ZeroizeOnDrop`
    /// literal spells every field once here instead of per subcase.
    fn exact_message_request(
        context_id: &str,
        session_handle: u64,
        function: ParameterOutputFunction,
        input_data_null_len: Option<u64>,
        associated_data_null_len: Option<u64>,
    ) -> pkcs11_proxy_ng_proto::ParameterOutputExactRequest {
        pkcs11_proxy_ng_proto::ParameterOutputExactRequest {
            exact_output_effects_version: 1,
            authenticated_parameters: None,
            client_context_id: context_id.to_owned(),
            session_handle,
            function: pkcs11_proxy_ng_proto::convert::output::parameter_output_function_to_i32(
                function,
            ),
            output_spec: Some(pkcs11_proxy_ng_proto::OutputBufferSpec {
                buffer_present: true,
                buffer_len: 8,
                length_pointer_null: false,
            }),
            input_data: Vec::new(),
            associated_data: Vec::new(),
            parameter: Vec::new(),
            parameter_out_spec: Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                buffer_present: false,
                buffer_len: 0,
                value: None,
            }),
            flags: 0,
            mechanism: None,
            wrapping_key_handle: 0,
            key_handle: 0,
            message_parameter: None,
            input_data_null_len,
            associated_data_null_len,
        }
    }

    async fn exact_message_ck_rv(
        ctx: &HandlerContext,
        request: pkcs11_proxy_ng_proto::ParameterOutputExactRequest,
    ) -> u64 {
        parameter_output_exact(ctx, Request::new(request))
            .await
            .unwrap()
            .into_inner()
            .output_result
            .expect("exact response must carry an output result")
            .ck_rv
    }

    /// S1D4 fix round 1: open a backend session and register its virtual
    /// handle, for valid-session precedence controls.
    async fn registered_virtual_session(
        manager: &Arc<ContextManager>,
        context_id: &ClientContextId,
        mock: &Arc<MockBackend>,
    ) -> u64 {
        let backend_session =
            mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        register_session_handle(
            manager,
            context_id,
            backend_session,
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        )
        .await
        .unwrap()
    }

    /// S1D4 fix round 1: a GCM structured parameter with the given IV
    /// encoding and an otherwise valid shape (12-byte IV extent, 128-bit
    /// tag), for null-positive vs well-formed wire combinations.
    fn gcm_wire(iv: Vec<u8>, iv_null_len: Option<u64>) -> MessageParameter {
        MessageParameter::GcmMessage(GcmMessageParams {
            iv,
            iv_null_len,
            iv_fixed_bits: 96,
            iv_generator: 0,
            tag: vec![0; 16],
            tag_null_len: None,
            tag_bits: 128,
        })
    }

    /// S1 defect 4: malformed arguments beat an invalid session. With
    /// `sanitize_inputs` on, a NULL/nonzero input or AAD encoding must yield
    /// the direct-identical `ARGUMENTS_BAD` even when the session handle is
    /// unregistered — never `SESSION_HANDLE_INVALID`. Both one-shot
    /// directions × both encodings.
    #[tokio::test]
    async fn malformed_input_beats_invalid_session_encrypt_message() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();
        let data_calls_before = mock.data_op_call_count();

        for function in
            [ParameterOutputFunction::EncryptMessage, ParameterOutputFunction::DecryptMessage]
        {
            for (input_null_len, aad_null_len) in [(Some(8), None), (None, Some(4))] {
                let rv = exact_message_ck_rv(
                    &handler,
                    exact_message_request(
                        &context_id.0,
                        invalid_session,
                        function,
                        input_null_len,
                        aad_null_len,
                    ),
                )
                .await;
                assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "function {function:?}");
            }
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(mock.data_op_call_count(), data_calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "shape-first rejection must not allocate operation state",
        );
    }

    /// S1 defect 4 across the remaining message arms: multipart-Next and
    /// Sign reject NULL/nonzero input before session resolution too. Both
    /// Next directions × input/AAD encodings (the hoisted AAD gate covers
    /// the whole Encrypt/Decrypt arm, including Next); Sign covers input
    /// only — Sign takes no AAD argument (never forwarded to the backend),
    /// so a Sign AAD encoding is immaterial on valid sessions too.
    #[tokio::test]
    async fn malformed_input_beats_invalid_session_next_and_sign() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();

        for (function, input_null_len, aad_null_len) in [
            (ParameterOutputFunction::EncryptMessageNext, Some(8), None),
            (ParameterOutputFunction::EncryptMessageNext, None, Some(4)),
            (ParameterOutputFunction::DecryptMessageNext, Some(8), None),
            (ParameterOutputFunction::DecryptMessageNext, None, Some(4)),
            (ParameterOutputFunction::SignMessage, Some(8), None),
            (ParameterOutputFunction::SignMessageNext, Some(8), None),
        ] {
            let rv = exact_message_ck_rv(
                &handler,
                exact_message_request(
                    &context_id.0,
                    invalid_session,
                    function,
                    input_null_len,
                    aad_null_len,
                ),
            )
            .await;
            assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "function {function:?}");
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "shape-first rejection must not allocate operation state",
        );
    }

    /// S1 defect 4 scope pin (#23): WITHOUT sanitize, an invalid
    /// session yields `SESSION_HANDLE_INVALID` regardless of request
    /// shape — even for malformed (NULL/nonzero) inputs. Spec §5.1.7
    /// precedence (5.1.2 session errors beat 5.1.6 argument errors)
    /// makes SHI-first the spec-literal default; the observed native
    /// args-first order (haskoki per the issue report, kryoptic per
    /// `kryoptic_d4_native_begin_checks_args_before_session`) is
    /// matched only in sanitize-on mode (explicit opt-in fidelity —
    /// default-path RV synthesis would need an ADR-0010 contract
    /// amendment). Guards against "fixing" the default path toward
    /// provider order.
    #[tokio::test]
    async fn invalid_session_yields_shi_sanitize_off_regardless_of_shape() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = false;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();
        let data_calls_before = mock.data_op_call_count();

        for (function, input_null_len, aad_null_len) in [
            (ParameterOutputFunction::EncryptMessage, None, None),
            (ParameterOutputFunction::EncryptMessage, Some(8), None),
            (ParameterOutputFunction::EncryptMessage, None, Some(4)),
            (ParameterOutputFunction::DecryptMessage, None, None),
            (ParameterOutputFunction::DecryptMessage, Some(8), None),
            (ParameterOutputFunction::DecryptMessage, None, Some(4)),
            (ParameterOutputFunction::EncryptMessageNext, None, None),
            (ParameterOutputFunction::EncryptMessageNext, Some(8), None),
            (ParameterOutputFunction::EncryptMessageNext, None, Some(4)),
            (ParameterOutputFunction::DecryptMessageNext, None, None),
            (ParameterOutputFunction::DecryptMessageNext, Some(8), None),
            (ParameterOutputFunction::DecryptMessageNext, None, Some(4)),
            (ParameterOutputFunction::SignMessage, None, None),
            (ParameterOutputFunction::SignMessage, Some(8), None),
            (ParameterOutputFunction::SignMessageNext, None, None),
            (ParameterOutputFunction::SignMessageNext, Some(8), None),
        ] {
            let rv = exact_message_ck_rv(
                &handler,
                exact_message_request(
                    &context_id.0,
                    invalid_session,
                    function,
                    input_null_len,
                    aad_null_len,
                ),
            )
            .await;
            assert_eq!(rv, CkRv::SESSION_HANDLE_INVALID.0, "function {function:?}");
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(mock.data_op_call_count(), data_calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "invalid sessions must not allocate operation state",
        );
    }

    /// S1 defect 4 negative: a well-shaped request on an invalid session
    /// still yields `SESSION_HANDLE_INVALID` — only malformed requests move.
    /// All six message functions.
    #[tokio::test]
    async fn well_shaped_request_on_invalid_session_still_rejected() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();

        for function in [
            ParameterOutputFunction::EncryptMessage,
            ParameterOutputFunction::DecryptMessage,
            ParameterOutputFunction::EncryptMessageNext,
            ParameterOutputFunction::DecryptMessageNext,
            ParameterOutputFunction::SignMessage,
            ParameterOutputFunction::SignMessageNext,
        ] {
            let rv = exact_message_ck_rv(
                &handler,
                exact_message_request(&context_id.0, invalid_session, function, None, None),
            )
            .await;
            assert_eq!(rv, CkRv::SESSION_HANDLE_INVALID.0, "function {function:?}");
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "invalid sessions must not allocate operation state",
        );
    }

    /// S1 defect 4 Sign alignment: the hoisted sanitize gate precedes the
    /// installed-shape check, matching the Encrypt/Decrypt arm's pre-existing
    /// sanitize-before-shape order — NULL/nonzero input on an operation-less
    /// session yields `ARGUMENTS_BAD`, not `OPERATION_NOT_INITIALIZED`.
    /// Inter-arm uniformity only; the direct args-vs-uninitialized-operation
    /// order is unverified here (no message-capable token in this repo's
    /// matrix) and awaits the reporter's consumer re-run.
    #[tokio::test]
    async fn sign_sanitize_beats_uninitialized_operation() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend_session =
            mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let virtual_session = register_session_handle(
            &manager,
            &context_id,
            backend_session,
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        )
        .await
        .unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;

        let rv = exact_message_ck_rv(
            &handler,
            exact_message_request(
                &context_id.0,
                virtual_session,
                ParameterOutputFunction::SignMessage,
                Some(8),
                None,
            ),
        )
        .await;
        assert_eq!(rv, CkRv::ARGUMENTS_BAD.0);
    }

    /// S1 defect 4 fix round 1 (Important 1): the residual NULL/nonzero
    /// `param_out_spec` gate beats an invalid session too. With
    /// `sanitize_inputs` on, an absent output-parameter buffer with nonzero
    /// claimed length must yield `ARGUMENTS_BAD` even when the session
    /// handle is unregistered — with or without a structured parameter.
    #[tokio::test]
    async fn malformed_param_out_beats_invalid_session() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();
        let data_calls_before = mock.data_op_call_count();

        let well_formed_gcm = gcm_wire(vec![0x11; 12], None);
        let well_formed_wire = pkcs11_proxy_ng_proto::MessageParameter::from(&well_formed_gcm);
        for function in [
            ParameterOutputFunction::EncryptMessage,
            ParameterOutputFunction::DecryptMessage,
            ParameterOutputFunction::EncryptMessageNext,
            ParameterOutputFunction::DecryptMessageNext,
        ] {
            for message_parameter in [None, Some(well_formed_wire.clone())] {
                let mut request =
                    exact_message_request(&context_id.0, invalid_session, function, None, None);
                request.message_parameter = message_parameter;
                request.parameter_out_spec = Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                    buffer_present: false,
                    buffer_len: 16,
                    value: None,
                });
                let rv = exact_message_ck_rv(&handler, request).await;
                assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "function {function:?}");
            }
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(mock.data_op_call_count(), data_calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "shape-first rejection must not allocate operation state",
        );
    }

    /// S1 defect 4 fix round 1 (Important 1): a successfully-parsed
    /// null-positive structured message parameter beats an invalid session
    /// too. With `sanitize_inputs` on, a NULL IV with nonzero claimed
    /// length must yield `ARGUMENTS_BAD` even when the session handle is
    /// unregistered.
    #[tokio::test]
    async fn malformed_message_parameter_beats_invalid_session() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();
        let data_calls_before = mock.data_op_call_count();

        let null_positive = gcm_wire(Vec::new(), Some(12));
        let provider_len = native_message_parameter_len(&null_positive).unwrap();
        for function in [
            ParameterOutputFunction::EncryptMessage,
            ParameterOutputFunction::DecryptMessage,
            ParameterOutputFunction::EncryptMessageNext,
            ParameterOutputFunction::DecryptMessageNext,
        ] {
            let mut request =
                exact_message_request(&context_id.0, invalid_session, function, None, None);
            request.message_parameter = Some((&null_positive).into());
            request.parameter_out_spec = Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                buffer_present: true,
                buffer_len: provider_len,
                value: None,
            });
            let rv = exact_message_ck_rv(&handler, request).await;
            assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "function {function:?}");
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(mock.data_op_call_count(), data_calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "shape-first rejection must not allocate operation state",
        );
    }

    /// S1 defect 4 scope pin, param_out envelope (#23.4
    /// solved-package): WITHOUT sanitize, a NULL/nonzero
    /// parameter-out envelope on an invalid session yields
    /// `SESSION_HANDLE_INVALID`, not the observed native
    /// args-first `ARGUMENTS_BAD`. Sanitizer hoisting is opt-in;
    /// the default keeps SHI-first per spec §5.1.7. Mirrors
    /// `malformed_param_out_beats_invalid_session` (sanitize-on).
    /// RED history: a probe asserting provider-order AB fails with
    /// 179 (SHI).
    #[tokio::test]
    async fn malformed_param_out_yields_shi_sanitize_off() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = false;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();
        let data_calls_before = mock.data_op_call_count();

        let well_formed_gcm = gcm_wire(vec![0x11; 12], None);
        let well_formed_wire = pkcs11_proxy_ng_proto::MessageParameter::from(&well_formed_gcm);
        for function in [
            ParameterOutputFunction::EncryptMessage,
            ParameterOutputFunction::DecryptMessage,
            ParameterOutputFunction::EncryptMessageNext,
            ParameterOutputFunction::DecryptMessageNext,
        ] {
            for message_parameter in [None, Some(well_formed_wire.clone())] {
                let mut request =
                    exact_message_request(&context_id.0, invalid_session, function, None, None);
                request.message_parameter = message_parameter;
                request.parameter_out_spec = Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                    buffer_present: false,
                    buffer_len: 16,
                    value: None,
                });
                let rv = exact_message_ck_rv(&handler, request).await;
                assert_eq!(rv, CkRv::SESSION_HANDLE_INVALID.0, "function {function:?}");
            }
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(mock.data_op_call_count(), data_calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "invalid sessions must not allocate operation state",
        );
    }

    /// S1 defect 4 scope pin, embedded parameter (#23.4
    /// solved-package): WITHOUT sanitize, a successfully-parsed
    /// null-positive structured message parameter on an invalid
    /// session yields `SESSION_HANDLE_INVALID`, not the observed
    /// native args-first `ARGUMENTS_BAD`. Default keeps SHI-first
    /// per spec §5.1.7. Mirrors
    /// `malformed_message_parameter_beats_invalid_session`
    /// (sanitize-on). RED history: a probe asserting provider-order
    /// AB fails with 179 (SHI).
    #[tokio::test]
    async fn malformed_message_parameter_yields_shi_sanitize_off() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = false;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();
        let data_calls_before = mock.data_op_call_count();

        let null_positive = gcm_wire(Vec::new(), Some(12));
        let provider_len = native_message_parameter_len(&null_positive).unwrap();
        for function in [
            ParameterOutputFunction::EncryptMessage,
            ParameterOutputFunction::DecryptMessage,
            ParameterOutputFunction::EncryptMessageNext,
            ParameterOutputFunction::DecryptMessageNext,
        ] {
            let mut request =
                exact_message_request(&context_id.0, invalid_session, function, None, None);
            request.message_parameter = Some((&null_positive).into());
            request.parameter_out_spec = Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                buffer_present: true,
                buffer_len: provider_len,
                value: None,
            });
            let rv = exact_message_ck_rv(&handler, request).await;
            assert_eq!(rv, CkRv::SESSION_HANDLE_INVALID.0, "function {function:?}");
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(mock.data_op_call_count(), data_calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "invalid sessions must not allocate operation state",
        );
    }

    /// S1 defect 4 fix round 1 (Minor 3, pair a): the entailed
    /// double-malformation order — a NULL-dereference shape beats a
    /// proxy-side spec malformation in both message arms. The session is
    /// valid, so only the shape-vs-spec order is exercised: at BASE
    /// f38e74b every subcase yields `MECHANISM_PARAM_INVALID` (RED there),
    /// at HEAD all yield `ARGUMENTS_BAD`.
    #[tokio::test]
    async fn double_malformation_yields_arguments_bad_in_both_arms() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;
        let virtual_session = registered_virtual_session(&manager, &context_id, &mock).await;
        let calls_before = mock.message_parameter_call_count();

        // NULL/nonzero input + missing output spec, both arms.
        for function in
            [ParameterOutputFunction::EncryptMessage, ParameterOutputFunction::SignMessage]
        {
            let mut request =
                exact_message_request(&context_id.0, virtual_session, function, Some(8), None);
            request.output_spec = None;
            let rv = exact_message_ck_rv(&handler, request).await;
            assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "function {function:?}");
        }

        // NULL/nonzero param_out + missing output spec (Encrypt arm).
        let mut request = exact_message_request(
            &context_id.0,
            virtual_session,
            ParameterOutputFunction::EncryptMessage,
            None,
            None,
        );
        request.output_spec = None;
        request.parameter_out_spec = Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
            buffer_present: false,
            buffer_len: 16,
            value: None,
        });
        let rv = exact_message_ck_rv(&handler, request).await;
        assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "param_out double-malformation");

        // Null-positive structured parameter + missing output spec.
        let null_positive = gcm_wire(Vec::new(), Some(12));
        let provider_len = native_message_parameter_len(&null_positive).unwrap();
        let mut request = exact_message_request(
            &context_id.0,
            virtual_session,
            ParameterOutputFunction::EncryptMessage,
            None,
            None,
        );
        request.output_spec = None;
        request.message_parameter = Some((&null_positive).into());
        request.parameter_out_spec = Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
            buffer_present: true,
            buffer_len: provider_len,
            value: None,
        });
        let rv = exact_message_ck_rv(&handler, request).await;
        assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "message-parameter double-malformation");

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "shape-first rejection must not allocate operation state",
        );
    }

    /// S1 defect 4 fix round 1: wire-parse failures defer to the below-lock
    /// flow — an unparsable structured parameter on an invalid session
    /// still yields the session error, preserving the T2-pinned
    /// session-beats-MPI order (only successfully-parsed null-positive
    /// parameters take the hoisted path). The valid-session controls prove
    /// each wire shape genuinely fails parsing.
    #[tokio::test]
    async fn unparsable_wire_parameter_defers_to_session() {
        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let context_id = manager.create_context(None).await.unwrap();
        let mut handler = HandlerContext::for_test(&manager, &backend);
        handler.sanitize_inputs = true;
        let invalid_session = 10_000u64;
        let calls_before = mock.message_parameter_call_count();

        // Materialized IV bytes AND a NULL encoding: wire validation fails
        // with MECHANISM_PARAM_INVALID.
        let inconsistent_iv = gcm_wire(vec![0x11; 4], Some(4));
        let inconsistent_wire = pkcs11_proxy_ng_proto::MessageParameter::from(&inconsistent_iv);
        // Absent oneof: wire validation fails (with ARGUMENTS_BAD) — still
        // a parse failure, so it still defers.
        let absent_oneof =
            pkcs11_proxy_ng_proto::MessageParameter { params: None, parameter_encoding_version: 0 };
        for function in [
            ParameterOutputFunction::EncryptMessage,
            ParameterOutputFunction::DecryptMessage,
            ParameterOutputFunction::EncryptMessageNext,
            ParameterOutputFunction::DecryptMessageNext,
        ] {
            for wire in [inconsistent_wire.clone(), absent_oneof.clone()] {
                let mut request =
                    exact_message_request(&context_id.0, invalid_session, function, None, None);
                request.message_parameter = Some(wire);
                let rv = exact_message_ck_rv(&handler, request).await;
                assert_eq!(rv, CkRv::SESSION_HANDLE_INVALID.0, "function {function:?}");
            }
        }

        assert_eq!(mock.message_parameter_call_count(), calls_before);
        assert_eq!(
            manager.get_context(&context_id, |context| context.message_operations.len()).await,
            Some(0),
            "invalid sessions must not allocate operation state",
        );

        // Valid-session controls: install the GCM operation shape so the
        // request reaches wire parsing, then each malformation must surface
        // its own RV rather than the session error.
        let virtual_session = registered_virtual_session(&manager, &context_id, &mock).await;
        let operation = manager
            .message_operation_lock(
                &context_id,
                VirtualHandle(virtual_session),
                MessageOperation::Encrypt,
            )
            .await
            .unwrap();
        operation.lock().await.shape = Some(MessageParameterShape::Gcm);
        let mut request = exact_message_request(
            &context_id.0,
            virtual_session,
            ParameterOutputFunction::EncryptMessage,
            None,
            None,
        );
        request.message_parameter = Some(inconsistent_wire);
        let rv = exact_message_ck_rv(&handler, request).await;
        assert_eq!(rv, CkRv::MECHANISM_PARAM_INVALID.0, "inconsistent-IV control");
        let mut request = exact_message_request(
            &context_id.0,
            virtual_session,
            ParameterOutputFunction::EncryptMessage,
            None,
            None,
        );
        request.message_parameter = Some(absent_oneof);
        let rv = exact_message_ck_rv(&handler, request).await;
        assert_eq!(rv, CkRv::ARGUMENTS_BAD.0, "absent-oneof control");
    }

    /// R4: craft a v1-opaque wire parameter (`opaque_message_params` +
    /// `parameter_encoding_version == 1`) carrying exactly `data`.
    fn v1_opaque_wire(data: Vec<u8>) -> pkcs11_proxy_ng_proto::MessageParameter {
        let declared_len = data.len() as u64;
        pkcs11_proxy_ng_proto::MessageParameter {
            params: Some(pkcs11_proxy_ng_proto::message_parameter::Params::OpaqueMessageParams(
                pkcs11_proxy_ng_proto::OpaqueMessageParams { data, declared_len },
            )),
            parameter_encoding_version: 1,
        }
    }

    /// R4: a v1-opaque message parameter (Unmodeled shape + Raw bytes) is
    /// accepted end-to-end on the one-shot and Next paths in both
    /// directions, with and without sanitization — the R3-decoded bytes
    /// reach the provider, which acks the exact byte length, and success
    /// carries a (no-output) effects carrier.
    #[tokio::test]
    async fn v1_opaque_oneshot_and_next_accepted_encrypt_decrypt() {
        for sanitize in [false, true] {
            for function in [
                ParameterOutputFunction::EncryptMessage,
                ParameterOutputFunction::DecryptMessage,
                ParameterOutputFunction::EncryptMessageNext,
                ParameterOutputFunction::DecryptMessageNext,
            ] {
                let mock = Arc::new(MockBackend::default_test());
                mock.initialize().unwrap();
                let backend: Arc<dyn Pkcs11Backend> = mock.clone();
                let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
                manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
                let context_id = manager.create_context(None).await.unwrap();
                let mut handler = HandlerContext::for_test(&manager, &backend);
                handler.sanitize_inputs = sanitize;
                let virtual_session =
                    registered_virtual_session(&manager, &context_id, &mock).await;
                let kind = match function {
                    ParameterOutputFunction::EncryptMessage
                    | ParameterOutputFunction::EncryptMessageNext => MessageOperation::Encrypt,
                    ParameterOutputFunction::DecryptMessage
                    | ParameterOutputFunction::DecryptMessageNext => MessageOperation::Decrypt,
                    _ => unreachable!(),
                };
                manager
                    .message_operation_lock(&context_id, VirtualHandle(virtual_session), kind)
                    .await
                    .unwrap()
                    .lock()
                    .await
                    .shape = Some(MessageParameterShape::Unmodeled);
                let calls_before = mock.message_parameter_call_count();

                let mut request =
                    exact_message_request(&context_id.0, virtual_session, function, None, None);
                request.message_parameter = Some(v1_opaque_wire(vec![0xA5; 16]));
                request.parameter_out_spec = Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                    buffer_present: true,
                    buffer_len: 16,
                    value: None,
                });
                let response = parameter_output_exact(&handler, Request::new(request))
                    .await
                    .unwrap()
                    .into_inner();
                let output = response.output_result.expect("exact response carries output");
                assert_eq!(output.ck_rv, CkRv::OK.0, "function {function:?} sanitize={sanitize}");
                assert_eq!(
                    mock.message_parameter_call_count(),
                    calls_before + 1,
                    "v1-opaque must reach the provider: {function:?} sanitize={sanitize}",
                );
                let ack = response.parameter_result.expect("exact response carries param ack");
                assert_eq!(ack.ck_rv, CkRv::OK.0);
                assert_eq!(ack.returned_len, 16);
                assert_eq!(ack.value, Some(Vec::new()));
                assert!(
                    response.message_effects.is_some(),
                    "success carries a (None, no-output) effects carrier"
                );
            }
        }
    }

    /// R4 pin: undecodable message encodings keep their R3 RVs at the
    /// one-shot/Next layer in both sanitize modes — legacy `raw` (any
    /// version) is fail-closed MPI, a per-message version newer than the
    /// daemon is FNS, and a v1-opaque body under version 0 is
    /// contradictory-metadata MPI. Undecodable bytes never take the
    /// sanitize-gated AB path.
    #[tokio::test]
    async fn undecodable_message_encodings_keep_r3_rvs() {
        let legacy_raw_v0 = pkcs11_proxy_ng_proto::MessageParameter {
            params: Some(pkcs11_proxy_ng_proto::message_parameter::Params::Raw(vec![0xA5; 16])),
            parameter_encoding_version: 0,
        };
        let legacy_raw_v1 = pkcs11_proxy_ng_proto::MessageParameter {
            params: Some(pkcs11_proxy_ng_proto::message_parameter::Params::Raw(vec![0xA5; 16])),
            parameter_encoding_version: 1,
        };
        let mut newer_version = v1_opaque_wire(vec![0xA5; 16]);
        newer_version.parameter_encoding_version = 2;
        let mut contradictory = v1_opaque_wire(vec![0xA5; 16]);
        contradictory.parameter_encoding_version = 0;
        let vectors = [
            ("legacy-raw v0", legacy_raw_v0, CkRv::MECHANISM_PARAM_INVALID),
            ("legacy-raw v1", legacy_raw_v1, CkRv::MECHANISM_PARAM_INVALID),
            ("version-newer", newer_version, CkRv::FUNCTION_NOT_SUPPORTED),
            ("opaque-under-v0", contradictory, CkRv::MECHANISM_PARAM_INVALID),
        ];
        for sanitize in [false, true] {
            for function in [
                ParameterOutputFunction::EncryptMessage,
                ParameterOutputFunction::DecryptMessage,
                ParameterOutputFunction::EncryptMessageNext,
                ParameterOutputFunction::DecryptMessageNext,
            ] {
                let mock = Arc::new(MockBackend::default_test());
                mock.initialize().unwrap();
                let backend: Arc<dyn Pkcs11Backend> = mock.clone();
                let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
                manager.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
                let context_id = manager.create_context(None).await.unwrap();
                let mut handler = HandlerContext::for_test(&manager, &backend);
                handler.sanitize_inputs = sanitize;
                let virtual_session =
                    registered_virtual_session(&manager, &context_id, &mock).await;
                let kind = match function {
                    ParameterOutputFunction::EncryptMessage
                    | ParameterOutputFunction::EncryptMessageNext => MessageOperation::Encrypt,
                    ParameterOutputFunction::DecryptMessage
                    | ParameterOutputFunction::DecryptMessageNext => MessageOperation::Decrypt,
                    _ => unreachable!(),
                };
                manager
                    .message_operation_lock(&context_id, VirtualHandle(virtual_session), kind)
                    .await
                    .unwrap()
                    .lock()
                    .await
                    .shape = Some(MessageParameterShape::Unmodeled);
                let calls_before = mock.message_parameter_call_count();
                for (label, wire, expected) in &vectors {
                    let mut request =
                        exact_message_request(&context_id.0, virtual_session, function, None, None);
                    request.message_parameter = Some(wire.clone());
                    request.parameter_out_spec =
                        Some(pkcs11_proxy_ng_proto::ParameterRoundtripSpec {
                            buffer_present: true,
                            buffer_len: 16,
                            value: None,
                        });
                    let rv = exact_message_ck_rv(&handler, request).await;
                    assert_eq!(rv, expected.0, "{label} function {function:?} sanitize={sanitize}");
                }
                assert_eq!(
                    mock.message_parameter_call_count(),
                    calls_before,
                    "undecodable bytes must not reach the provider: {function:?} \
                     sanitize={sanitize}",
                );
            }
        }
    }

    /// R4: a v1-opaque parameter is a present buffer, not a null-positive
    /// (S2-mandated flip: it no longer takes the sanitize-gated AB path),
    /// and its native footprint is the byte length itself (mirrors T1's
    /// backend arm). Structured shapes are bit-identical.
    #[test]
    fn raw_null_positive_and_native_len() {
        let raw = MessageParameter::Raw(SecretBytes::new(vec![0xA5; 16]));
        assert!(!message_parameter_has_null_positive(&raw));
        assert_eq!(native_message_parameter_len(&raw), Ok(16));
        let empty_raw = MessageParameter::Raw(SecretBytes::new(Vec::new()));
        assert!(!message_parameter_has_null_positive(&empty_raw));
        assert_eq!(native_message_parameter_len(&empty_raw), Ok(0));

        let well_formed = gcm_wire(vec![0x11; 12], None);
        assert!(!message_parameter_has_null_positive(&well_formed));
        assert_eq!(
            native_message_parameter_len(&well_formed),
            Ok(std::mem::size_of::<cryptoki_sys::CK_GCM_MESSAGE_PARAMS>() as u64)
        );
        let null_positive = gcm_wire(Vec::new(), Some(12));
        assert!(message_parameter_has_null_positive(&null_positive));
    }
}
