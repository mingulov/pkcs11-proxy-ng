use std::sync::Arc;
use std::time::Instant;

use tonic::{Request, Response, Status};

use pkcs11_proxy_ng_audit::EventClass;
use pkcs11_proxy_ng_types::shape_descriptors::Operation;
use pkcs11_proxy_ng_types::{
    CkAttribute, CkMechanismParams, CkObjectClass, CkObjectHandle, CkRv, CkSessionHandle,
    PointerBytes, Sp800108DerivedKey, ValidatedMechanismParams,
};

use super::super::authorization::{UndeclaredClass, class_mint_permitted, mechanism_permitted};
use super::super::convert_template_opt;
use super::super::mechanism_handles::remap_mechanism_handles;
use super::super::mechanism_input::{
    check_operator_exclusion, current_registry_snapshot, daemon_validation_abis,
    sanitize_mechanism_input, validate_mechanism_transport,
};
use super::super::service_utils::{
    LateMintedObjects, ObjectMintCompletionOwner, ensure_private_mint_allowed,
    ensure_private_use_allowed, gate_object_handle, parse_mechanism,
    register_session_object_handle, register_session_object_pair, resolve_session,
    resolve_session_and_key, spawn_backend, template_declares_private_object,
    template_declares_token_object,
};
use crate::server::context_manager::{ClientContextId, ContextManager};
use crate::server::grpc_service::audit_events::emit_auth_event;
use crate::server::handle_map::{BackendHandle, Moment, VirtualHandle};

const CK_SP800_108_KEY_HANDLE: u64 = 0x0000_0005;

use crate::server::grpc_service::HandlerContext;

/// Emit a fail-closed `KeyMgmt` audit record after the operation completes.
/// On audit sink failure, returns `CKR_FUNCTION_FAILED` instead of the real
/// response (ADR-0012 fail-closed contract).
macro_rules! audit_key_mgmt {
    ($ctx:expr, $ctx_id:expr, $method:expr, $session:expr, $response:expr, $started:expr, $fail_response:expr) => {{
        let ck_rv = $response.get_ref().ck_rv;
        if emit_auth_event(
            $ctx,
            $ctx_id,
            $method,
            EventClass::KeyMgmt,
            None,
            $session,
            ck_rv,
            $started,
        )
        .is_err()
        {
            return Ok(Response::new($fail_response));
        }
        Ok($response)
    }};
}

/// Outer dispatcher: captures timing + identity, delegates to the impl, then
/// emits a fail-closed `KeyMgmt` audit record.
pub(crate) async fn generate_key_pair(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::GenerateKeyPairRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::GenerateKeyPairResponse>, Status> {
    let started = Instant::now();
    let ctx_id = ClientContextId(request.get_ref().client_context_id.clone());
    let session_for_audit = Some(request.get_ref().session_handle);
    let response = generate_key_pair_impl(ctx, request).await?;
    audit_key_mgmt!(
        ctx,
        &ctx_id,
        "C_GenerateKeyPair",
        session_for_audit,
        response,
        started,
        pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
            ck_rv: CkRv::FUNCTION_FAILED.0,
            public_key_handle: 0,
            private_key_handle: 0,
        }
    )
}

async fn generate_key_pair_impl(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::GenerateKeyPairRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::GenerateKeyPairResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok(session) => session,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: rv.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }));
        }
    };

    // S2 §6: single registry snapshot feeds exclusion and transport
    // validation for this request.
    let registry = match current_registry_snapshot(ctx) {
        Ok(registry) => registry,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: rv.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }));
        }
    };
    let mechanism = match parse_mechanism(req.mechanism) {
        Ok(mechanism) => mechanism,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: rv.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }));
        }
    };
    // S2 §6: operator exclusion precedes authorization.
    if let Err(rv) = check_operator_exclusion(&registry, mechanism.mechanism_type) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
            ck_rv: rv.0,
            public_key_handle: 0,
            private_key_handle: 0,
        }));
    }

    // Mechanism policy gate (G3-PR3 Task 3): deny before backend call when the
    // principal's grant does not include this key-generation mechanism.
    if !mechanism_permitted(ctx, &ctx_id, req.session_handle, mechanism.mechanism_type).await {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
            ck_rv: CkRv::MECHANISM_INVALID.0,
            public_key_handle: 0,
            private_key_handle: 0,
        }));
    }

    // S2 §6: transport validation (representable-shape gate) over the
    // single snapshot precedes handle translation.
    let (daemon_native_abi, daemon_width_abi) = daemon_validation_abis();
    let validated = match validate_mechanism_transport(
        &registry,
        &mechanism,
        Operation::General,
        daemon_native_abi,
        daemon_width_abi,
    ) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: rv.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }));
        }
    };
    let validated =
        match remap_mechanism_handles(ctx, &ctx_id, req.session_handle, session.0, validated).await
        {
            Ok(validated) => validated,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                    ck_rv: rv.0,
                    public_key_handle: 0,
                    private_key_handle: 0,
                }));
            }
        };

    let public_key_template =
        match convert_template_opt(&req.public_key_template, req.public_template_null) {
            Ok(template) => template,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                    ck_rv: rv,
                    public_key_handle: 0,
                    private_key_handle: 0,
                }));
            }
        };

    let private_key_template =
        match convert_template_opt(&req.private_key_template, req.private_template_null) {
            Ok(template) => template,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                    ck_rv: rv,
                    public_key_handle: 0,
                    private_key_handle: 0,
                }));
            }
        };

    // NULL templates carry no attributes; classification treats them as empty.
    let public_view = public_key_template.as_deref().unwrap_or(&[]);
    let private_view = private_key_template.as_deref().unwrap_or(&[]);

    // D6(1): refuse minting a private object while logically logged out.
    for template in [public_view, private_view] {
        if let Err(rv) =
            ensure_private_mint_allowed(ctx_mgr, &ctx_id, req.session_handle, template).await
        {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: rv.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }));
        }
    }

    // W1-L7-05: mint-time class gate per template (implied PUBLIC_KEY /
    // PRIVATE_KEY when CKA_CLASS is omitted). Either half denied denies
    // the whole mint, before the backend runs.
    for (template, default) in
        [(public_view, CkObjectClass::PUBLIC_KEY), (private_view, CkObjectClass::PRIVATE_KEY)]
    {
        if !class_mint_permitted(
            ctx,
            &ctx_id,
            req.session_handle,
            template,
            UndeclaredClass::Implied(default),
        )
        .await
        {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: CkRv::ATTRIBUTE_VALUE_INVALID.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }));
        }
    }

    // Each generated key is a session object unless its template marks
    // CKA_TOKEN; classify before the templates move into the backend call (B2).
    // Privacy bits are recorded alongside for the D6(1) USE enforcement.
    let public_is_token = template_declares_token_object(public_view);
    let private_is_token = template_declares_token_object(private_view);
    let public_is_private = template_declares_private_object(public_view);
    let private_is_private = template_declares_private_object(private_view);
    let virtual_session = VirtualHandle(req.session_handle);
    let backend = Arc::clone(backend_ref);
    // R20 (S2 §6): optional sanitizer between remap and backend call.
    let validated = match sanitize_mechanism_input(ctx.sanitize_inputs, validated) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: rv.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }));
        }
    };
    // P2-13: own the late result (both keys) until registration adopts
    // them; no `.await` between the `spawn_backend` return and the
    // settle calls below.
    let (completion_tx, mut completion_owner) =
        ObjectMintCompletionOwner::arm_for_session(backend_ref, session);
    let result = spawn_backend(move || {
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let outcome = backend.generate_key_pair(
            session,
            &validated,
            public_key_template.as_deref(),
            private_key_template.as_deref(),
        );
        let captured = capture.captured();
        drop(capture);
        let _ = completion_tx.send(match &outcome {
            Ok((public_key, private_key)) => Ok(LateMintedObjects::from_captured(
                session,
                [CkObjectHandle(public_key.0 as u64), CkObjectHandle(private_key.0 as u64)],
                &captured,
            )),
            Err(rv) => Err(*rv),
        });
        outcome
    })
    .await?;

    match result {
        Ok((public_key, private_key)) => {
            let virtual_handles = register_session_object_pair(
                ctx_mgr,
                &ctx_id,
                virtual_session,
                CkObjectHandle(public_key.0 as u64),
                public_is_token,
                public_is_private,
                CkObjectHandle(private_key.0 as u64),
                private_is_token,
                private_is_private,
                completion_owner.armed_at(),
            )
            .await;
            match virtual_handles {
                Some((public_key_handle, private_key_handle)) => {
                    completion_owner.disarm();
                    Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                        ck_rv: CkRv::OK.0,
                        public_key_handle,
                        private_key_handle,
                    }))
                }
                // Context gone: stay armed so the owner destroys the
                // unadopted pair instead of leaking both keys.
                None => Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                    ck_rv: CkRv::CRYPTOKI_NOT_INITIALIZED.0,
                    public_key_handle: 0,
                    private_key_handle: 0,
                })),
            }
        }
        Err(error) => {
            completion_owner.settle_on_error();
            Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyPairResponse {
                ck_rv: error.0,
                public_key_handle: 0,
                private_key_handle: 0,
            }))
        }
    }
}

/// Outer dispatcher: captures timing + identity, delegates to the impl, then
/// emits a fail-closed `KeyMgmt` audit record.
pub(crate) async fn generate_key(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::GenerateKeyRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::GenerateKeyResponse>, Status> {
    let started = Instant::now();
    let ctx_id = ClientContextId(request.get_ref().client_context_id.clone());
    let session_for_audit = Some(request.get_ref().session_handle);
    let response = generate_key_impl(ctx, request).await?;
    audit_key_mgmt!(
        ctx,
        &ctx_id,
        "C_GenerateKey",
        session_for_audit,
        response,
        started,
        pkcs11_proxy_ng_proto::GenerateKeyResponse {
            ck_rv: CkRv::FUNCTION_FAILED.0,
            key_handle: 0,
            mechanism_out: None,
        }
    )
}

async fn generate_key_impl(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::GenerateKeyRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::GenerateKeyResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok(session) => session,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };

    // S2 §6: single registry snapshot feeds exclusion and transport
    // validation for this request.
    let registry = match current_registry_snapshot(ctx) {
        Ok(registry) => registry,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    let mechanism = match parse_mechanism(req.mechanism) {
        Ok(mechanism) => mechanism,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    // S2 §6: operator exclusion precedes authorization.
    if let Err(rv) = check_operator_exclusion(&registry, mechanism.mechanism_type) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
            ck_rv: rv.0,
            key_handle: 0,
            mechanism_out: None,
        }));
    }

    // Mechanism policy gate (G3-PR3 Task 3): deny before backend call when the
    // principal's grant does not include this key-generation mechanism.
    if !mechanism_permitted(ctx, &ctx_id, req.session_handle, mechanism.mechanism_type).await {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
            ck_rv: CkRv::MECHANISM_INVALID.0,
            key_handle: 0,
            mechanism_out: None,
        }));
    }

    // S2 §6: transport validation (representable-shape gate) over the
    // single snapshot precedes handle translation.
    let (daemon_native_abi, daemon_width_abi) = daemon_validation_abis();
    let validated = match validate_mechanism_transport(
        &registry,
        &mechanism,
        Operation::General,
        daemon_native_abi,
        daemon_width_abi,
    ) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    let validated =
        match remap_mechanism_handles(ctx, &ctx_id, req.session_handle, session.0, validated).await
        {
            Ok(validated) => validated,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                    ck_rv: rv.0,
                    key_handle: 0,
                    mechanism_out: None,
                }));
            }
        };

    let template = match convert_template_opt(&req.template, req.template_null) {
        Ok(template) => template,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: rv,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };

    // A NULL template carries no attributes; classification treats it as empty.
    let template_view = template.as_deref().unwrap_or(&[]);

    // D6(1): refuse minting a private object while logically logged out.
    if let Err(rv) =
        ensure_private_mint_allowed(ctx_mgr, &ctx_id, req.session_handle, template_view).await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
            ck_rv: rv.0,
            key_handle: 0,
            mechanism_out: None,
        }));
    }

    // W1-L7-05: mint-time class gate (implied SECRET_KEY when CKA_CLASS is
    // omitted), before the backend runs.
    if !class_mint_permitted(
        ctx,
        &ctx_id,
        req.session_handle,
        template_view,
        UndeclaredClass::Implied(CkObjectClass::SECRET_KEY),
    )
    .await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
            ck_rv: CkRv::ATTRIBUTE_VALUE_INVALID.0,
            key_handle: 0,
            mechanism_out: None,
        }));
    }

    let mechanism_type = validated.mechanism().mechanism_type;
    // A generated key is a session object unless its template marks CKA_TOKEN;
    // classify before the template moves into the backend call (B2). The
    // privacy bit is recorded for the D6(1) USE enforcement.
    let is_token = template_declares_token_object(template_view);
    let is_private = template_declares_private_object(template_view);
    let virtual_session = VirtualHandle(req.session_handle);
    let backend = Arc::clone(backend_ref);
    // R20 (S2 §6): optional sanitizer between remap and backend call.
    let validated = match sanitize_mechanism_input(ctx.sanitize_inputs, validated) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    // P2-13: own the late result until registration adopts the key;
    // no `.await` between the `spawn_backend` return and the settle
    // calls below. Extraction is the primary handle only: this path
    // never virtualizes handles out of `mechanism_out`, so none are
    // adopted from it either.
    let (completion_tx, mut completion_owner) =
        ObjectMintCompletionOwner::arm_for_session(backend_ref, session);
    let result = spawn_backend(move || {
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let outcome = backend.generate_key_with_output(session, &validated, template.as_deref());
        let captured = capture.captured();
        drop(capture);
        let _ = completion_tx.send(match &outcome {
            Ok((object, _)) => Ok(LateMintedObjects::from_captured(
                session,
                [CkObjectHandle(object.0 as u64)],
                &captured,
            )),
            Err(rv) => Err(*rv),
        });
        outcome
    })
    .await?;

    match result {
        Ok((object, mechanism_out_params)) => {
            let key_handle = register_session_object_handle(
                ctx_mgr,
                &ctx_id,
                virtual_session,
                CkObjectHandle(object.0 as u64),
                is_token,
                Some(is_private),
                completion_owner.armed_at(),
            )
            .await;
            // Adopted: disarm. Zero (context gone) stays armed so the
            // owner destroys the unadopted key.
            if key_handle != 0 {
                completion_owner.disarm();
            }
            let mechanism_out = match mechanism_out_params
                .map(|params| {
                    pkcs11_proxy_ng_proto::Mechanism::try_from(
                        &pkcs11_proxy_ng_types::CkMechanism {
                            mechanism_type,
                            params: Some(params),
                        },
                    )
                })
                .transpose()
            {
                Ok(mechanism_out) => mechanism_out,
                // The backend returned output params the wire cannot
                // represent (e.g. a nested template, W1-C8-01): fail
                // loudly rather than report success with silently
                // dropped output. Shape matches the backend-error arm.
                Err(rv) => {
                    return Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                        ck_rv: rv.0,
                        key_handle: 0,
                        mechanism_out: None,
                    }));
                }
            };
            Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: CkRv::OK.0,
                key_handle,
                mechanism_out,
            }))
        }
        Err(error) => {
            completion_owner.settle_on_error();
            Ok(Response::new(pkcs11_proxy_ng_proto::GenerateKeyResponse {
                ck_rv: error.0,
                key_handle: 0,
                mechanism_out: None,
            }))
        }
    }
}

/// Outer dispatcher: captures timing + identity, delegates to the impl, then
/// emits a fail-closed `KeyMgmt` audit record.
pub(crate) async fn derive_key(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::DeriveKeyRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::DeriveKeyResponse>, Status> {
    let started = Instant::now();
    let ctx_id = ClientContextId(request.get_ref().client_context_id.clone());
    let session_for_audit = Some(request.get_ref().session_handle);
    let response = derive_key_impl(ctx, request).await?;
    audit_key_mgmt!(
        ctx,
        &ctx_id,
        "C_DeriveKey",
        session_for_audit,
        response,
        started,
        pkcs11_proxy_ng_proto::DeriveKeyResponse {
            ck_rv: CkRv::FUNCTION_FAILED.0,
            key_handle: 0,
            mechanism_out: None,
        }
    )
}

async fn derive_key_impl(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::DeriveKeyRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::DeriveKeyResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    // The base-key position is key-typed: a destroyed base key must answer
    // CKR_KEY_HANDLE_INVALID (0x60), matching every other key-taking path.
    let (session, base_key) = match resolve_session_and_key(
        ctx,
        &ctx_id,
        req.session_handle,
        req.base_key_handle,
    )
    .await
    {
        Ok(handles) => handles,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };

    // S2 §6: single registry snapshot feeds exclusion and transport
    // validation for this request.
    let registry = match current_registry_snapshot(ctx) {
        Ok(registry) => registry,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    let mechanism = match parse_mechanism(req.mechanism) {
        Ok(mechanism) => mechanism,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    // S2 §6: operator exclusion precedes authorization.
    if let Err(rv) = check_operator_exclusion(&registry, mechanism.mechanism_type) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
            ck_rv: rv.0,
            key_handle: 0,
            mechanism_out: None,
        }));
    }

    // Mechanism policy gate (G3-PR3 Task 3): deny before backend call when the
    // principal's grant does not include this derive mechanism.
    if !mechanism_permitted(ctx, &ctx_id, req.session_handle, mechanism.mechanism_type).await {
        return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
            ck_rv: CkRv::MECHANISM_INVALID.0,
            key_handle: 0,
            mechanism_out: None,
        }));
    }

    // S2 §6: transport validation (representable-shape gate) over the
    // single snapshot precedes handle translation.
    let (daemon_native_abi, daemon_width_abi) = daemon_validation_abis();
    let validated = match validate_mechanism_transport(
        &registry,
        &mechanism,
        Operation::General,
        daemon_native_abi,
        daemon_width_abi,
    ) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    // Translate every embedded object handle carried inside the mechanism
    // parameters (HKDF salt key, ECDH/MQV private-data keys, TLS key-material
    // secrets, CKM_CONCATENATE_BASE_AND_KEY handle, …) from the caller's
    // virtual handle space to the backend's, gating through per-object authz
    // when active (B1 + C1). SP800-108's byte-encoded input key handles are
    // handled separately just below.
    let validated =
        match remap_mechanism_handles(ctx, &ctx_id, req.session_handle, session.0, validated).await
        {
            Ok(validated) => validated,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                    ck_rv: rv.0,
                    key_handle: 0,
                    mechanism_out: None,
                }));
            }
        };

    let validated = match resolve_sp800_108_key_handle_data_params(
        ctx,
        &ctx_id,
        req.session_handle,
        session,
        validated,
    )
    .await
    {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };

    let template = match convert_template_opt(&req.template, req.template_null) {
        Ok(template) => template,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };

    // A NULL template carries no attributes; classification treats it as empty.
    let template_view = template.as_deref().unwrap_or(&[]);

    // Each key this call creates has a template of its own.
    let mut templates = vec![template_view];
    templates.extend(additional_derived_key_templates(validated.mechanism().params.as_ref()));

    // D6(1): refuse minting a private object while logically logged out.
    // (The private base key itself is refused by the USE check inside
    // resolve_session_and_key above.)
    for template in &templates {
        if let Err(rv) =
            ensure_private_mint_allowed(ctx_mgr, &ctx_id, req.session_handle, template).await
        {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    }

    // W1-L7-05: mint-time class gate, before the backend runs.
    for template in &templates {
        if !class_mint_permitted(
            ctx,
            &ctx_id,
            req.session_handle,
            template,
            UndeclaredClass::Unknown,
        )
        .await
        {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: CkRv::ATTRIBUTE_VALUE_INVALID.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    }

    let mechanism_type = validated.mechanism().mechanism_type;
    // A derived key is a session object unless CKA_TOKEN is set (B2). The
    // privacy bit is recorded for the D6(1) USE enforcement.
    let is_token = template_declares_token_object(template_view);
    let is_private = template_declares_private_object(template_view);
    let virtual_session = VirtualHandle(req.session_handle);
    let backend = Arc::clone(backend_ref);
    // R20 (S2 §6): optional sanitizer between remap and backend call.
    let validated = match sanitize_mechanism_input(ctx.sanitize_inputs, validated) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
                mechanism_out: None,
            }));
        }
    };
    // P2-13: own the late result until the primary key and every
    // output-param handle are adopted below. The closure extracts
    // the minted set from the raw backend result (before the
    // virtualize rewrites) under the same `CKR_OK` trust condition.
    let (completion_tx, mut completion_owner) =
        ObjectMintCompletionOwner::arm_for_session(backend_ref, session);
    let result = spawn_backend(move || {
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let outcome = backend.derive_key_with_output_result(
            session,
            &validated,
            base_key,
            template.as_deref(),
        );
        let captured = capture.captured();
        drop(capture);
        let _ = completion_tx.send(match &outcome {
            Ok(derive_result) if derive_result.rv.is_ok() => Ok(LateMintedObjects::from_captured(
                session,
                derive_minted_handles(derive_result),
                &captured,
            )),
            Ok(derive_result) => Err(derive_result.rv),
            Err(rv) => Err(*rv),
        });
        outcome
    })
    .await?;

    match result {
        Ok(mut derive_result) => {
            let key_handle = if derive_result.rv.is_ok() {
                match derive_result.key_handle {
                    Some(object) => {
                        register_session_object_handle(
                            ctx_mgr,
                            &ctx_id,
                            virtual_session,
                            object,
                            is_token,
                            Some(is_private),
                            completion_owner.armed_at(),
                        )
                        .await
                    }
                    None => 0,
                }
            } else {
                // Inner error RV: no handle is trusted minted (the
                // extraction reported `Err`); the mutated
                // `mechanism_out` is still surfaced unchanged below.
                completion_owner.disarm();
                0
            };
            if derive_result.rv.is_ok()
                && let Some(ref mut params) = derive_result.mechanism_out
            {
                virtualize_sp800_108_additional_handles(
                    ctx_mgr,
                    &ctx_id,
                    virtual_session,
                    params,
                    completion_owner.armed_at(),
                )
                .await;
                virtualize_key_mat_out_handles(
                    ctx_mgr,
                    &ctx_id,
                    virtual_session,
                    is_token,
                    params,
                    completion_owner.armed_at(),
                )
                .await;
            }
            // Adopted: disarm after the last registration. A primary
            // that failed to register (context gone) stays armed so
            // the owner destroys the whole unadopted minted set.
            if derive_result.rv.is_ok() && (derive_result.key_handle.is_none() || key_handle != 0) {
                completion_owner.disarm();
            }
            let mechanism_out = match derive_result
                .mechanism_out
                .map(|params| {
                    pkcs11_proxy_ng_proto::Mechanism::try_from(
                        &pkcs11_proxy_ng_types::CkMechanism {
                            mechanism_type,
                            params: Some(params),
                        },
                    )
                })
                .transpose()
            {
                Ok(mechanism_out) => mechanism_out,
                // The backend returned output params the wire cannot
                // represent (e.g. a nested template, W1-C8-01): fail
                // loudly rather than report success with silently
                // dropped output. Shape matches the backend-error arm.
                Err(rv) => {
                    return Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                        ck_rv: rv.0,
                        key_handle: 0,
                        mechanism_out: None,
                    }));
                }
            };
            Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: derive_result.rv.0,
                key_handle,
                mechanism_out,
            }))
        }
        Err(error) => {
            completion_owner.settle_on_error();
            Ok(Response::new(pkcs11_proxy_ng_proto::DeriveKeyResponse {
                ck_rv: error.0,
                key_handle: 0,
                mechanism_out: None,
            }))
        }
    }
}

/// Which SP800-108 form carries the `data_params` under resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sp800108Form {
    Kdf,
    FeedbackKdf,
}

/// Resolve SP800-108 byte-encoded key handles in KDF params, gating each
/// through object/class authorization when active. The native session is kept
/// separate from the embedded object, since metadata reads require both.
/// Consumes and returns the validated mechanism (S2 §6 remap stage).
async fn resolve_sp800_108_key_handle_data_params(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session_handle: u64,
    backend_session: CkSessionHandle,
    validated: ValidatedMechanismParams,
) -> Result<ValidatedMechanismParams, CkRv> {
    // Resolve each KEY_HANDLE slot in parameter order, staging the
    // encoded backend-handle bytes. The fallible-operation order (read →
    // resolve → D6/gate/denial → width check per slot) matches the former
    // interleaved walk exactly; only the byte writes are deferred to the
    // substitution below (unobservable — any error returns before dispatch).
    let (form, data_params) = match validated.mechanism().params.as_ref() {
        Some(CkMechanismParams::Sp800108Kdf(params)) => (
            Sp800108Form::Kdf,
            params.data_params_presence.as_present().map(Vec::as_slice).unwrap_or(&[]),
        ),
        Some(CkMechanismParams::Sp800108FeedbackKdf(params)) => (
            Sp800108Form::FeedbackKdf,
            params.data_params_presence.as_present().map(Vec::as_slice).unwrap_or(&[]),
        ),
        _ => return Ok(validated),
    };
    let mut staged: Vec<(usize, Vec<u8>)> = Vec::new();
    for (index, data_param) in data_params.iter().enumerate() {
        if data_param.type_ != CK_SP800_108_KEY_HANDLE {
            continue;
        }
        // A NULL element value reads as empty (the legacy mirror was
        // empty for NULL), so the width check below rejects it exactly
        // as before.
        let exposed = match &data_param.value_presence {
            PointerBytes::Present(secret) => secret.expose(read_sp800_108_key_handle_value),
            PointerBytes::Null { .. } => read_sp800_108_key_handle_value(&[]),
        };
        let (virtual_handle, width) = exposed?;
        let final_handle = resolve_sp800_108_key_handle_slot(
            ctx,
            ctx_id,
            virtual_session_handle,
            backend_session,
            virtual_handle,
        )
        .await?;
        staged.push((index, write_sp800_108_key_handle_value(final_handle, width)?));
    }
    if staged.is_empty() {
        return Ok(validated);
    }
    // Sync apply: substitute the resolved backend handles (widths and
    // lengths preserved, so the validated properties carry over).
    Ok(validated.substitute_handles(|mechanism| {
        let data_params = match (&mut mechanism.params, form) {
            (Some(CkMechanismParams::Sp800108Kdf(params)), Sp800108Form::Kdf) => {
                params.data_params_presence.as_present_mut()
            }
            (Some(CkMechanismParams::Sp800108FeedbackKdf(params)), Sp800108Form::FeedbackKdf) => {
                params.data_params_presence.as_present_mut()
            }
            _ => None,
        };
        // Unreachable: `form` was derived from this same value, and a
        // non-empty stage list implies the array is present.
        let Some(data_params) = data_params else { return };
        for (index, bytes) in staged {
            // Unreachable: indices were collected from this same list.
            if let Some(data_param) = data_params.get_mut(index) {
                data_param.value_presence = PointerBytes::present_copy(&bytes);
            }
        }
    }))
}

async fn resolve_sp800_108_key_handle_slot(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session_handle: u64,
    backend_session: CkSessionHandle,
    virtual_handle: u64,
) -> Result<u64, CkRv> {
    let backend_handle = ctx
        .context_manager
        .get_context(ctx_id, |lci| lci.object_handles.resolve(VirtualHandle(virtual_handle)))
        .await
        .and_then(|resolved| resolved)
        .ok_or(CkRv::OBJECT_HANDLE_INVALID)?;

    // D6(1): the byte-encoded input key is a USE of the embedded key —
    // refuse while the caller is logically logged out (before the
    // per-object gate below, like the primary-handle chokepoints).
    if backend_handle.0 != 0 {
        ensure_private_use_allowed(
            ctx,
            ctx_id,
            virtual_session_handle,
            virtual_handle,
            backend_session,
            CkObjectHandle(backend_handle.0),
        )
        .await?;
    }

    let final_handle = if (ctx.token_policy.per_object_active()
        || ctx.token_policy.per_class_active())
        && backend_handle.0 != 0
    {
        gate_object_handle(
            ctx,
            ctx_id,
            virtual_session_handle,
            virtual_handle,
            BackendHandle(backend_session.0),
            CkObjectHandle(backend_handle.0),
        )
        .await
    } else {
        CkObjectHandle(backend_handle.0)
    };

    // A denied nonzero key must not become a different parameter (zero).
    // Match shared embedded-handle denial before any provider dispatch.
    if virtual_handle != 0 && final_handle.0 == 0 {
        return Err(CkRv::OBJECT_HANDLE_INVALID);
    }
    Ok(final_handle.0)
}

fn read_sp800_108_key_handle_value(value: &[u8]) -> Result<(u64, usize), CkRv> {
    match value.len() {
        8 => {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(value);
            Ok((u64::from_ne_bytes(bytes), 8))
        }
        4 => {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(value);
            Ok((u32::from_ne_bytes(bytes) as u64, 4))
        }
        _ => Err(CkRv::MECHANISM_PARAM_INVALID),
    }
}

fn write_sp800_108_key_handle_value(handle: u64, width: usize) -> Result<Vec<u8>, CkRv> {
    match width {
        8 => Ok(handle.to_ne_bytes().to_vec()),
        4 => Ok(u32::try_from(handle)
            .map_err(|_| CkRv::OBJECT_HANDLE_INVALID)?
            .to_ne_bytes()
            .to_vec()),
        _ => Err(CkRv::MECHANISM_PARAM_INVALID),
    }
}

/// P2-13 settlement extraction for a completed derive: every backend
/// handle the call minted — the primary key plus the output-param
/// handles the `virtualize_*` helpers below would adopt (SP800-108
/// additional derived keys, SSL3/TLS/WTLS key-mat OUT handles).
/// Trusted only on inner `CKR_OK`, mirroring the adoption condition
/// exactly: on an error RV the output fields may echo caller input,
/// and destroying those could hit unrelated objects. Zero handles
/// are filtered by [`LateMintedObjects`].
fn derive_minted_handles(
    result: &pkcs11_proxy_ng_backend::traits::CkDeriveKeyOutputResult,
) -> Vec<CkObjectHandle> {
    let mut handles = Vec::new();
    if !result.rv.is_ok() {
        return handles;
    }
    if let Some(primary) = result.key_handle {
        handles.push(primary);
    }
    match &result.mechanism_out {
        Some(CkMechanismParams::Sp800108Kdf(params)) => {
            if let Some(keys) = params.additional_derived_keys_presence.as_present() {
                handles.extend(keys.iter().map(|key| key.key_handle));
            }
        }
        Some(CkMechanismParams::Sp800108FeedbackKdf(params)) => {
            if let Some(keys) = params.additional_derived_keys_presence.as_present() {
                handles.extend(keys.iter().map(|key| key.key_handle));
            }
        }
        Some(CkMechanismParams::Ssl3KeyMat(params)) => handles.extend([
            params.client_mac_secret_handle,
            params.server_mac_secret_handle,
            params.client_key_handle,
            params.server_key_handle,
        ]),
        Some(CkMechanismParams::WtlsKeyMat(params)) => {
            handles.extend([params.mac_secret_handle, params.key_handle])
        }
        _ => {}
    }
    handles
}

/// The templates of the keys an SP800-108 derivation creates besides the main
/// one. A NULL template carries no attributes.
fn additional_derived_key_templates(params: Option<&CkMechanismParams>) -> Vec<&[CkAttribute]> {
    let keys = match params {
        Some(CkMechanismParams::Sp800108Kdf(params)) => &params.additional_derived_keys_presence,
        Some(CkMechanismParams::Sp800108FeedbackKdf(params)) => {
            &params.additional_derived_keys_presence
        }
        _ => return Vec::new(),
    };
    keys.as_present()
        .into_iter()
        .flatten()
        .map(|key| key.template_presence.as_present().map_or(&[][..], Vec::as_slice))
        .collect()
}

async fn virtualize_sp800_108_additional_handles(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    virtual_session: VirtualHandle,
    params: &mut CkMechanismParams,
    started: Moment,
) {
    match params {
        CkMechanismParams::Sp800108Kdf(params) => {
            virtualize_derived_key_handles(
                ctx_mgr,
                ctx_id,
                virtual_session,
                params
                    .additional_derived_keys_presence
                    .as_present_mut()
                    .map(Vec::as_mut_slice)
                    .unwrap_or(&mut []),
                started,
            )
            .await;
        }
        CkMechanismParams::Sp800108FeedbackKdf(params) => {
            virtualize_derived_key_handles(
                ctx_mgr,
                ctx_id,
                virtual_session,
                params
                    .additional_derived_keys_presence
                    .as_present_mut()
                    .map(Vec::as_mut_slice)
                    .unwrap_or(&mut []),
                started,
            )
            .await;
        }
        _ => {}
    }
}

async fn virtualize_derived_key_handles(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    virtual_session: VirtualHandle,
    derived_keys: &mut [Sp800108DerivedKey],
    started: Moment,
) {
    for derived_key in derived_keys {
        if derived_key.key_handle != CkObjectHandle(0) {
            // m-1: derived keys are always private secret keys. Each key is
            // bound to the derive session per its own template (B2), so a
            // session additional key evicts — mapping and privacy bit — when
            // the owner session closes instead of lingering as a stale
            // mapping that over-refuses with CKR_USER_NOT_LOGGED_IN.
            derived_key.key_handle = CkObjectHandle(
                register_session_object_handle(
                    ctx_mgr,
                    ctx_id,
                    virtual_session,
                    derived_key.key_handle,
                    template_declares_token_object(
                        derived_key
                            .template_presence
                            .as_present()
                            .map(Vec::as_slice)
                            .unwrap_or(&[]),
                    ),
                    Some(true),
                    started,
                )
                .await,
            );
        }
    }
}

/// Register + rewrite each non-zero OUT handle in SSL3/TLS/WTLS key-material
/// `mechanism_out` (F6/D4). Without this the key-mat handles flow back native
/// and unresolvable (`CKR_OBJECT_HANDLE_INVALID` on readback). Mirrors
/// [`virtualize_sp800_108_additional_handles`]; `Ssl3KeyMatParams` covers the
/// TLS12 layout as well.
async fn virtualize_key_mat_out_handles(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    virtual_session: VirtualHandle,
    is_token_object: bool,
    params: &mut CkMechanismParams,
    started: Moment,
) {
    let handles: &mut [&mut CkObjectHandle] = match params {
        CkMechanismParams::Ssl3KeyMat(p) => &mut [
            &mut p.client_mac_secret_handle,
            &mut p.server_mac_secret_handle,
            &mut p.client_key_handle,
            &mut p.server_key_handle,
        ],
        CkMechanismParams::WtlsKeyMat(p) => &mut [&mut p.mac_secret_handle, &mut p.key_handle],
        _ => return,
    };
    for handle in handles {
        if **handle != CkObjectHandle(0) {
            // m-1: key-mat OUT handles are always private secret keys. Key-mat
            // params carry no per-key template, so the outputs inherit the
            // derive template's token classification (like the primary
            // derived key) and bind to the derive session (B2): a session
            // output's mapping and privacy bit evict on owner-session close.
            **handle = CkObjectHandle(
                register_session_object_handle(
                    ctx_mgr,
                    ctx_id,
                    virtual_session,
                    **handle,
                    is_token_object,
                    Some(true),
                    started,
                )
                .await,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::server::grpc_service::HandlerContext;
    use crate::server::grpc_service::service_utils::resolve_session_and_object;
    use crate::server::handle_map::BackendHandle;
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend as _};
    use pkcs11_proxy_ng_types::{
        CkMechanism, CkMechanismType, CkSlotId, MechanismRegistry, PointerArray, PointerBytes,
        PrfDataParam, Sp800108FeedbackKdfParams, Sp800108KdfParams,
    };

    /// Build a minimal `HandlerContext` with no per-object policy (fast path for
    /// SP800-108 unit tests that only care about handle resolution, not gating).
    fn make_ctx(ctx_mgr: &Arc<ContextManager>) -> HandlerContext {
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
            Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        HandlerContext::for_test(ctx_mgr, &backend)
    }

    /// Wrap typed SP800-108 params in a validated mechanism for resolver
    /// unit tests (typed passthrough over the embedded default registry).
    fn validated_for_resolver_tests(
        params: CkMechanismParams,
        mechanism_type: CkMechanismType,
    ) -> ValidatedMechanismParams {
        let registry = MechanismRegistry::load(None).expect("embedded registry loads");
        let (native_abi, width_abi) = daemon_validation_abis();
        validate_mechanism_transport(
            &registry,
            &CkMechanism { mechanism_type, params: Some(params) },
            Operation::General,
            native_abi,
            width_abi,
        )
        .expect("typed params pass transport validation")
    }

    #[tokio::test]
    async fn resolves_sp800_108_key_handle_data_param_to_backend_handle_bytes() {
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx = make_ctx(&ctx_mgr);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let backend_key = BackendHandle(0xABCD_0102);
        let virtual_key =
            ctx_mgr.get_context(&ctx_id, |c| c.object_handles.insert(backend_key)).await.unwrap();
        let handle_value = virtual_key.0.to_ne_bytes().to_vec();
        let data_params = vec![PrfDataParam {
            type_: CK_SP800_108_KEY_HANDLE,
            value_presence: PointerBytes::present_copy(&handle_value),
        }];
        let params = CkMechanismParams::Sp800108FeedbackKdf(Sp800108FeedbackKdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(data_params.clone()),
            iv_presence: PointerBytes::present_copy(&[0xA5; 16]),
            additional_derived_keys_presence: PointerArray::present(Vec::new()),
        });
        let validated = validated_for_resolver_tests(
            params,
            CkMechanismType(cryptoki_sys::CKM_SP800_108_FEEDBACK_KDF as u64),
        );

        // Virtual session handle = 0 is fine; per_object_active() is false so it
        // is not used for gate lookup.
        let validated = resolve_sp800_108_key_handle_data_params(
            &ctx,
            &ctx_id,
            0,
            CkSessionHandle(0),
            validated,
        )
        .await
        .unwrap();

        let CkMechanismParams::Sp800108FeedbackKdf(params) = validated.into_inner().params.unwrap()
        else {
            panic!("expected SP800-108 feedback KDF params");
        };
        assert_eq!(
            *params.data_params_presence.as_present().unwrap()[0]
                .value_presence
                .as_present()
                .unwrap(),
            backend_key.0.to_ne_bytes().to_vec().into()
        );
    }

    #[tokio::test]
    async fn rejects_malformed_sp800_108_key_handle_data_param_width() {
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx = make_ctx(&ctx_mgr);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let data_params = vec![PrfDataParam {
            type_: CK_SP800_108_KEY_HANDLE,
            value_presence: PointerBytes::present_copy(&[1, 2, 3]),
        }];
        let params = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(data_params.clone()),
            additional_derived_keys_presence: PointerArray::present(Vec::new()),
        });
        let validated = validated_for_resolver_tests(
            params,
            CkMechanismType(cryptoki_sys::CKM_SP800_108_COUNTER_KDF as u64),
        );

        let err = resolve_sp800_108_key_handle_data_params(
            &ctx,
            &ctx_id,
            0,
            CkSessionHandle(0),
            validated,
        )
        .await
        .unwrap_err();

        assert_eq!(err, CkRv::MECHANISM_PARAM_INVALID);
    }

    #[tokio::test]
    async fn rejects_sp800_108_backend_handle_that_cannot_fit_encoded_width() {
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx = make_ctx(&ctx_mgr);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let virtual_key = ctx_mgr
            .get_context(&ctx_id, |c| c.object_handles.insert(BackendHandle(u32::MAX as u64 + 1)))
            .await
            .unwrap();
        let input = (virtual_key.0 as u32).to_ne_bytes().to_vec();
        let params = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType(cryptoki_sys::CKM_SHA256_HMAC as u64),
            data_params_presence: PointerArray::present(vec![PrfDataParam {
                type_: CK_SP800_108_KEY_HANDLE,
                value_presence: PointerBytes::present_copy(&input),
            }]),
            additional_derived_keys_presence: PointerArray::present(vec![]),
        });
        let validated = validated_for_resolver_tests(
            params,
            CkMechanismType(cryptoki_sys::CKM_SP800_108_COUNTER_KDF as u64),
        );
        assert_eq!(
            resolve_sp800_108_key_handle_data_params(
                &ctx,
                &ctx_id,
                0,
                CkSessionHandle(0),
                validated
            )
            .await
            .map(|_| ()),
            Err(CkRv::OBJECT_HANDLE_INVALID)
        );
        // Failure yields no mechanism value at all (consume/return), so a
        // truncated handle cannot be serialized by construction; the former
        // post-failure byte assertion is subsumed by the type boundary.
    }

    /// F-02 with the T20 D6(1) refinement: the SP800-108 byte-encoded input
    /// key handle is a USE of the embedded key. Logged out with no other
    /// holder, the backend's verdict decides (forward); logged out while
    /// another tenant holds the slot login, refuse (anti-riding); logged
    /// in, resolve normally.
    #[tokio::test]
    async fn sp800_108_private_embedded_key_use_while_logged_out() {
        use crate::server::context_manager::LoginState;
        use crate::server::slot_map::BackendSlotId;

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx = make_ctx(&ctx_mgr);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let slot = BackendSlotId(CkSlotId(0));
        let backend_key = BackendHandle(0xABCD_0102);
        // A session on the slot (logged out: no login_state entry) plus a
        // mint-recorded-private embedded key.
        let (virtual_session, virtual_key) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let vs = c.register_session(BackendHandle(77), slot);
                let vk = c.object_handles.insert(backend_key);
                c.object_private.insert(vk, true);
                (vs, vk)
            })
            .await
            .unwrap();
        let params = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(vec![PrfDataParam {
                type_: CK_SP800_108_KEY_HANDLE,
                value_presence: PointerBytes::present_copy(&virtual_key.0.to_ne_bytes()),
            }]),
            additional_derived_keys_presence: PointerArray::present(Vec::new()),
        });
        let validated = validated_for_resolver_tests(
            params,
            CkMechanismType(cryptoki_sys::CKM_SP800_108_COUNTER_KDF as u64),
        );

        // Logged out, no other holder → forwarded (backend decides).
        let validated = resolve_sp800_108_key_handle_data_params(
            &ctx,
            &ctx_id,
            virtual_session.0,
            CkSessionHandle(77),
            validated,
        )
        .await
        .unwrap();
        let CkMechanismParams::Sp800108Kdf(params) = validated.into_inner().params.unwrap() else {
            unreachable!()
        };
        assert_eq!(
            *params.data_params_presence.as_present().unwrap()[0]
                .value_presence
                .as_present()
                .unwrap(),
            backend_key.0.to_ne_bytes().to_vec().into()
        );

        // Logged out while another tenant holds the slot login → refused.
        let ctx_other = ctx_mgr.create_context(None).await.unwrap();
        ctx_mgr.get_context(&ctx_other, |c| c.login_state.insert(slot, LoginState::User)).await;
        let params2 = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(vec![PrfDataParam {
                type_: CK_SP800_108_KEY_HANDLE,
                value_presence: PointerBytes::present_copy(&virtual_key.0.to_ne_bytes()),
            }]),
            additional_derived_keys_presence: PointerArray::present(Vec::new()),
        });
        let validated2 = validated_for_resolver_tests(
            params2,
            CkMechanismType(cryptoki_sys::CKM_SP800_108_COUNTER_KDF as u64),
        );
        assert_eq!(
            resolve_sp800_108_key_handle_data_params(
                &ctx,
                &ctx_id,
                virtual_session.0,
                CkSessionHandle(77),
                validated2,
            )
            .await
            .map(|_| ()),
            Err(CkRv::USER_NOT_LOGGED_IN)
        );

        // Logged in → resolves to the backend handle bytes.
        ctx_mgr.get_context(&ctx_id, |c| c.login_state.insert(slot, LoginState::User)).await;
        let params3 = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(vec![PrfDataParam {
                type_: CK_SP800_108_KEY_HANDLE,
                value_presence: PointerBytes::present_copy(&virtual_key.0.to_ne_bytes()),
            }]),
            additional_derived_keys_presence: PointerArray::present(Vec::new()),
        });
        let validated3 = validated_for_resolver_tests(
            params3,
            CkMechanismType(cryptoki_sys::CKM_SP800_108_COUNTER_KDF as u64),
        );
        let validated3 = resolve_sp800_108_key_handle_data_params(
            &ctx,
            &ctx_id,
            virtual_session.0,
            CkSessionHandle(77),
            validated3,
        )
        .await
        .unwrap();
        let CkMechanismParams::Sp800108Kdf(params3) = validated3.into_inner().params.unwrap()
        else {
            unreachable!()
        };
        assert_eq!(
            *params3.data_params_presence.as_present().unwrap()[0]
                .value_presence
                .as_present()
                .unwrap(),
            backend_key.0.to_ne_bytes().to_vec().into()
        );
    }

    /// F6: key-mat OUT handles in a successful derive's `mechanism_out` must
    /// come back virtualized (registered + rewritten); zero handles are left
    /// alone and non-key-mat params pass through untouched.
    #[tokio::test]
    async fn virtualizes_key_mat_out_handles_and_leaves_zeros_alone() {
        use pkcs11_proxy_ng_types::{
            Ssl3KeyMatParams, SslRandomData, WtlsKeyMatParams, WtlsRandomData,
        };

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |c| {
                c.register_session(
                    BackendHandle(77),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();

        let mut ssl3 = CkMechanismParams::Ssl3KeyMat(Ssl3KeyMatParams {
            mac_size_bits: 128,
            key_size_bits: 128,
            iv_size_bits: 0,
            is_export: false,
            random_info: SslRandomData {
                client_random_presence: PointerBytes::present_copy(&[1; 32]),
                server_random_presence: PointerBytes::present_copy(&[2; 32]),
            },
            prf_hash_mechanism: CkMechanismType(0),
            client_mac_secret_handle: CkObjectHandle(0xA1),
            server_mac_secret_handle: CkObjectHandle(0),
            client_key_handle: CkObjectHandle(0xA2),
            server_key_handle: CkObjectHandle(0xA3),
            client_iv_presence: PointerBytes::present_copy(&[]),
            server_iv_presence: PointerBytes::present_copy(&[]),
            returned_key_material_is_null: false,
        });
        virtualize_key_mat_out_handles(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            false,
            &mut ssl3,
            Moment::now(),
        )
        .await;
        let CkMechanismParams::Ssl3KeyMat(ssl3) = &ssl3 else { unreachable!() };
        assert_eq!(ssl3.server_mac_secret_handle.0, 0, "zero OUT handles stay zero");
        for (rewritten, backend) in [
            (ssl3.client_mac_secret_handle, 0xA1),
            (ssl3.client_key_handle, 0xA2),
            (ssl3.server_key_handle, 0xA3),
        ] {
            assert_ne!(rewritten.0, backend, "non-zero OUT handle must be rewritten");
            let resolved = ctx_mgr
                .get_context(&ctx_id, |c| {
                    c.object_handles.resolve(crate::server::handle_map::VirtualHandle(rewritten.0))
                })
                .await
                .unwrap();
            assert_eq!(resolved, Some(BackendHandle(backend)));
        }

        let mut wtls = CkMechanismParams::WtlsKeyMat(WtlsKeyMatParams {
            digest_mechanism: CkMechanismType(0x220),
            mac_size_bits: 128,
            key_size_bits: 128,
            iv_size_bits: 0,
            sequence_number: 0,
            is_export: false,
            random_info: WtlsRandomData {
                client_random_presence: PointerBytes::present_copy(&[3; 16]),
                server_random_presence: PointerBytes::present_copy(&[4; 16]),
            },
            mac_secret_handle: CkObjectHandle(0xB1),
            key_handle: CkObjectHandle(0),
            iv_presence: PointerBytes::present_copy(&[]),
            returned_key_material_is_null: false,
        });
        virtualize_key_mat_out_handles(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            false,
            &mut wtls,
            Moment::now(),
        )
        .await;
        let CkMechanismParams::WtlsKeyMat(wtls) = &wtls else { unreachable!() };
        assert_eq!(wtls.key_handle.0, 0);
        assert_ne!(wtls.mac_secret_handle.0, 0xB1);
        let resolved = ctx_mgr
            .get_context(&ctx_id, |c| {
                c.object_handles
                    .resolve(crate::server::handle_map::VirtualHandle(wtls.mac_secret_handle.0))
            })
            .await
            .unwrap();
        assert_eq!(resolved, Some(BackendHandle(0xB1)));

        // Non-key-mat params are untouched.
        let mut other = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(Vec::new()),
            additional_derived_keys_presence: PointerArray::present(Vec::new()),
        });
        virtualize_key_mat_out_handles(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            false,
            &mut other,
            Moment::now(),
        )
        .await;
        assert!(matches!(other, CkMechanismParams::Sp800108Kdf(_)));
    }

    /// m-1 with the T20 D6(1) refinement: virtualized key-mat / SP800-108
    /// OUT handles are always private secret keys, so registration records
    /// `object_private=true`. Logged-out USE forwards when no other tenant
    /// holds the slot login (backend decides, even with a failing probe)
    /// and refuses only while another tenant holds it (anti-riding).
    #[tokio::test]
    async fn virtualized_out_handles_recorded_private_gate_logged_out_use() {
        use crate::server::context_manager::LoginState;
        use crate::server::slot_map::BackendSlotId;
        use pkcs11_proxy_ng_types::{CkSlotId, Ssl3KeyMatParams, SslRandomData};

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx = make_ctx(&ctx_mgr);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let slot = BackendSlotId(CkSlotId(0));
        // Logged-out session (no login_state entry). Backend session 77 does
        // not exist in the mock, so any CKA_PRIVATE probe fails.
        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |c| c.register_session(BackendHandle(77), slot))
            .await
            .unwrap();

        // Key-mat OUT handle unknown to the mock backend.
        let mut ssl3 = CkMechanismParams::Ssl3KeyMat(Ssl3KeyMatParams {
            mac_size_bits: 128,
            key_size_bits: 128,
            iv_size_bits: 0,
            is_export: false,
            random_info: SslRandomData {
                client_random_presence: PointerBytes::present_copy(&[1; 32]),
                server_random_presence: PointerBytes::present_copy(&[2; 32]),
            },
            prf_hash_mechanism: CkMechanismType(0),
            client_mac_secret_handle: CkObjectHandle(0),
            server_mac_secret_handle: CkObjectHandle(0),
            client_key_handle: CkObjectHandle(0xA2),
            server_key_handle: CkObjectHandle(0),
            client_iv_presence: PointerBytes::present_copy(&[]),
            server_iv_presence: PointerBytes::present_copy(&[]),
            returned_key_material_is_null: false,
        });
        virtualize_key_mat_out_handles(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            false,
            &mut ssl3,
            Moment::now(),
        )
        .await;
        let CkMechanismParams::Ssl3KeyMat(ssl3) = &ssl3 else { unreachable!() };
        let v_key_mat = ssl3.client_key_handle;

        // SP800-108 additional derived-key handle unknown to the mock backend.
        let mut kdf = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(Vec::new()),
            additional_derived_keys_presence: PointerArray::present(vec![Sp800108DerivedKey {
                template_presence: PointerArray::present(Vec::new()),
                key_handle: CkObjectHandle(0xC1),
                ph_key_is_null: false,
            }]),
        });
        virtualize_sp800_108_additional_handles(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            &mut kdf,
            Moment::now(),
        )
        .await;
        let CkMechanismParams::Sp800108Kdf(kdf) = &kdf else { unreachable!() };
        let v_kdf = kdf.additional_derived_keys_presence.as_present().unwrap()[0].key_handle;

        for (name, virtual_handle, backend_handle) in
            [("key-mat", v_key_mat, 0xA2), ("sp800-108", v_kdf, 0xC1)]
        {
            let recorded = ctx_mgr
                .get_context(&ctx_id, |c| {
                    c.object_private
                        .get(&crate::server::handle_map::VirtualHandle(virtual_handle.0))
                        .copied()
                })
                .await
                .unwrap();
            assert_eq!(
                recorded,
                Some(true),
                "{name}: virtualized OUT handle must be recorded private at registration"
            );
            // No other tenant holds the slot login → forward verbatim so
            // the backend verdict is authoritative (even though the
            // CKA_PRIVATE probe would fail: backend session 77 is unknown
            // to the mock).
            assert_eq!(
                ensure_private_use_allowed(
                    &ctx,
                    &ctx_id,
                    virtual_session.0,
                    virtual_handle.0,
                    CkSessionHandle(77),
                    CkObjectHandle(backend_handle),
                )
                .await,
                Ok(()),
                "{name}: logged-out USE with no other login holder must forward"
            );
        }
        // A second tenant holding the slot login → logged-out USE on this
        // tenant refuses (anti-riding, same verdict as direct).
        let ctx_other = ctx_mgr.create_context(None).await.unwrap();
        ctx_mgr.get_context(&ctx_other, |c| c.login_state.insert(slot, LoginState::User)).await;
        for (name, virtual_handle, backend_handle) in
            [("key-mat", v_key_mat, 0xA2), ("sp800-108", v_kdf, 0xC1)]
        {
            assert_eq!(
                ensure_private_use_allowed(
                    &ctx,
                    &ctx_id,
                    virtual_session.0,
                    virtual_handle.0,
                    CkSessionHandle(77),
                    CkObjectHandle(backend_handle),
                )
                .await,
                Err(CkRv::USER_NOT_LOGGED_IN),
                "{name}: logged-out USE while another tenant holds the login must refuse"
            );
        }
    }

    /// T5-m1-followup: virtualized SP800-108/key-mat OUT handles are bound
    /// to the derive session (B2), so owner-session close evicts the mapping
    /// AND the m-1 privacy bit. A post-close USE from a fresh logged-out
    /// session then resolves unknown — skipping the privacy gate instead of
    /// over-refusing 257 — and the backend verdict (130) decides. A
    /// token-template SP800-108 additional key survives the close with its
    /// privacy bit intact; its logged-out USE forwards with no other login
    /// holder (backend decides) and refuses while another tenant holds the
    /// slot login (anti-riding).
    #[tokio::test]
    async fn virtualized_out_handles_evict_on_owner_session_close() {
        use crate::server::context_manager::LoginState;
        use crate::server::slot_map::BackendSlotId;
        use pkcs11_proxy_ng_types::{
            CkAttribute, CkAttributeType, CkAttributeValue, Ssl3KeyMatParams, SslRandomData,
        };

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx = make_ctx(&ctx_mgr);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let slot = BackendSlotId(CkSlotId(0));
        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |c| c.register_session(BackendHandle(77), slot))
            .await
            .unwrap();

        let mut kdf = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(Vec::new()),
            additional_derived_keys_presence: PointerArray::present(vec![
                Sp800108DerivedKey {
                    template_presence: PointerArray::present(Vec::new()),
                    key_handle: CkObjectHandle(0xC1),
                    ph_key_is_null: false,
                },
                Sp800108DerivedKey {
                    template_presence: PointerArray::present(vec![CkAttribute {
                        attr_type: CkAttributeType::TOKEN,
                        value: Some(CkAttributeValue::Bool(true)),
                    }]),
                    key_handle: CkObjectHandle(0xC2),
                    ph_key_is_null: false,
                },
            ]),
        });
        virtualize_sp800_108_additional_handles(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            &mut kdf,
            Moment::now(),
        )
        .await;
        let CkMechanismParams::Sp800108Kdf(kdf) = &kdf else { unreachable!() };
        let v_session_key =
            kdf.additional_derived_keys_presence.as_present().unwrap()[0].key_handle;
        let v_token_key = kdf.additional_derived_keys_presence.as_present().unwrap()[1].key_handle;

        let mut ssl3 = CkMechanismParams::Ssl3KeyMat(Ssl3KeyMatParams {
            mac_size_bits: 128,
            key_size_bits: 128,
            iv_size_bits: 0,
            is_export: false,
            random_info: SslRandomData {
                client_random_presence: PointerBytes::present_copy(&[1; 32]),
                server_random_presence: PointerBytes::present_copy(&[2; 32]),
            },
            prf_hash_mechanism: CkMechanismType(0),
            client_mac_secret_handle: CkObjectHandle(0),
            server_mac_secret_handle: CkObjectHandle(0),
            client_key_handle: CkObjectHandle(0xA2),
            server_key_handle: CkObjectHandle(0),
            client_iv_presence: PointerBytes::present_copy(&[]),
            server_iv_presence: PointerBytes::present_copy(&[]),
            returned_key_material_is_null: false,
        });
        virtualize_key_mat_out_handles(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            false,
            &mut ssl3,
            Moment::now(),
        )
        .await;
        let CkMechanismParams::Ssl3KeyMat(ssl3) = &ssl3 else { unreachable!() };
        let v_key_mat = ssl3.client_key_handle;

        // While the owner session lives, all three resolve and are recorded
        // private (m-1).
        for (name, virtual_handle) in [
            ("session sp800-108", v_session_key),
            ("token sp800-108", v_token_key),
            ("key-mat", v_key_mat),
        ] {
            let (resolved, recorded) = ctx_mgr
                .get_context(&ctx_id, |c| {
                    (
                        c.object_handles.resolve(VirtualHandle(virtual_handle.0)),
                        c.object_private.get(&VirtualHandle(virtual_handle.0)).copied(),
                    )
                })
                .await
                .unwrap();
            assert!(resolved.is_some(), "{name}: must resolve while the owner session lives");
            assert_eq!(recorded, Some(true), "{name}: must be recorded private (m-1)");
        }

        // Owner session closes: session OUT handles evict, the token key
        // survives with its privacy bit.
        ctx_mgr.get_context(&ctx_id, |c| c.remove_session(virtual_session)).await;
        for (name, virtual_handle, survives) in [
            ("session sp800-108", v_session_key, false),
            ("token sp800-108", v_token_key, true),
            ("key-mat", v_key_mat, false),
        ] {
            let (resolved, recorded) = ctx_mgr
                .get_context(&ctx_id, |c| {
                    (
                        c.object_handles.resolve(VirtualHandle(virtual_handle.0)),
                        c.object_private.get(&VirtualHandle(virtual_handle.0)).copied(),
                    )
                })
                .await
                .unwrap();
            assert_eq!(
                resolved.is_some(),
                survives,
                "{name}: post-close mapping presence must follow token classification"
            );
            assert_eq!(
                recorded,
                survives.then_some(true),
                "{name}: post-close privacy bit must evict with the mapping"
            );
        }

        // Post-close USE from a fresh logged-out session: the evicted handle
        // resolves unknown (forwarded as 0, so the backend verdict decides)
        // instead of tripping the stale-mapping 257 gate ...
        let fresh_session = ctx_mgr
            .get_context(&ctx_id, |c| c.register_session(BackendHandle(78), slot))
            .await
            .unwrap();
        let (_, backend_object) =
            resolve_session_and_object(&ctx, &ctx_id, fresh_session.0, v_session_key.0)
                .await
                .unwrap();
        assert_eq!(
            backend_object,
            CkObjectHandle(0),
            "evicted OUT handle must resolve unknown so the backend verdict decides"
        );
        // ... while the surviving private token key forwards (no other
        // login holder, so the backend verdict decides).
        resolve_session_and_object(&ctx, &ctx_id, fresh_session.0, v_token_key.0).await.unwrap();
        // Another tenant holding the slot login → logged-out USE of the
        // surviving private token key refuses (anti-riding).
        let ctx_other = ctx_mgr.create_context(None).await.unwrap();
        ctx_mgr.get_context(&ctx_other, |c| c.login_state.insert(slot, LoginState::User)).await;
        assert_eq!(
            resolve_session_and_object(&ctx, &ctx_id, fresh_session.0, v_token_key.0).await,
            Err(CkRv::USER_NOT_LOGGED_IN),
            "surviving private token key must refuse while another tenant holds the login"
        );
    }

    #[tokio::test]
    async fn derive_with_destroyed_base_key_answers_key_handle_invalid() {
        // Proxy-vs-direct finding (pkcs11-check 0.2.1rc1, nss-main,
        // test_derive_after_destroy_does_not_crash): the UAF probe passes
        // only on CKR_KEY_HANDLE_INVALID for a destroyed DeriveKey base
        // key. The base-key position is key-typed, so derive must use the
        // key-flavored resolver like every other key-taking Init path —
        // never the object flavor (CKR_OBJECT_HANDLE_INVALID).
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 16));
        let ctx = make_ctx(&ctx_mgr);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let (session_vh, obj_vh) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let svh = c.register_session(
                    BackendHandle(77),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                );
                let ovh = c.object_handles.insert(BackendHandle(42));
                // Mirror destroy_object's bookkeeping for the two maps that
                // matter here (fresh fixture: metadata/created/privacy
                // entries and cached attributes are all empty).
                c.object_handles.remove(ovh);
                c.destroyed_objects.insert(ovh);
                (svh, ovh)
            })
            .await
            .unwrap();
        let response = derive_key_impl(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DeriveKeyRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
                mechanism: None,
                base_key_handle: obj_vh.0,
                template: vec![],
                template_null: true,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(
            response.ck_rv,
            CkRv::KEY_HANDLE_INVALID.0,
            "destroyed DeriveKey base key must answer CKR_KEY_HANDLE_INVALID"
        );
    }

    /// P2-13 fixture: mock + backend session in a fresh context.
    /// Returns (mock, backend, ctx_mgr, ctx_id, virtual session).
    async fn generation_settlement_fixture() -> (
        Arc<MockBackend>,
        Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        Arc<ContextManager>,
        ClientContextId,
        u64,
    ) {
        let mock = Arc::new(MockBackend::new(
            vec![CkSlotId(0)],
            vec![
                CkMechanismType::AES_KEY_GEN,
                CkMechanismType::RSA_PKCS_KEY_PAIR_GEN,
                CkMechanismType::HKDF_DERIVE,
                CkMechanismType::SHA256,
            ],
        ));
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();
        let backend_session = mock
            .open_session(CkSlotId(0), pkcs11_proxy_ng_types::CkSessionFlags::default())
            .unwrap();
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();
        (mock, backend, ctx_mgr, ctx_id, session_vh.0)
    }

    async fn await_generation_settlement(mock: &Arc<MockBackend>, live: usize, destroys: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if mock.live_object_count() == live && mock.destroy_call_count() == destroys {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for mint settlement: live={} destroys={} (want live={live} destroys={destroys})",
                mock.live_object_count(),
                mock.destroy_call_count()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn parameterless_proto(mechanism_type: CkMechanismType) -> pkcs11_proxy_ng_proto::Mechanism {
        pkcs11_proxy_ng_proto::Mechanism::try_from(&CkMechanism { mechanism_type, params: None })
            .expect("parameterless mechanism converts")
    }

    /// P2-13: cancelling GenerateKey after native entry destroys the
    /// late-minted key exactly once and publishes no mapping.
    #[tokio::test]
    async fn generate_key_cancel_after_entry_leaves_no_orphan() {
        let (mock, backend, ctx_mgr, ctx_id, session_vh) = generation_settlement_fixture().await;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        mock.set_mint_gate(entered_tx, release_rx);

        let rpc = {
            let (ctx_mgr, backend, ctx_id) = (ctx_mgr.clone(), backend.clone(), ctx_id.clone());
            tokio::spawn(async move {
                generate_key_impl(
                    &HandlerContext::for_test(&ctx_mgr, &backend),
                    Request::new(pkcs11_proxy_ng_proto::GenerateKeyRequest {
                        client_context_id: ctx_id.0.clone(),
                        session_handle: session_vh,
                        mechanism: Some(parameterless_proto(CkMechanismType::AES_KEY_GEN)),
                        template: vec![],
                        template_null: false,
                    }),
                )
                .await
            })
        };
        let op = tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(Duration::from_secs(10)).expect("native entry observed")
        })
        .await
        .unwrap();
        assert_eq!(op, "generate_key");
        rpc.abort();
        assert!(rpc.await.expect_err("aborted join must err").is_cancelled());
        release_tx.send(()).expect("parked worker alive");
        await_generation_settlement(&mock, 0, 1).await;
        let published =
            ctx_mgr.get_context(&ctx_id, |ctx| ctx.created_objects.len()).await.unwrap_or(0);
        assert_eq!(published, 0, "cancelled mint must never publish a mapping");
    }

    /// P2-13: cancelling GenerateKeyPair after native entry destroys
    /// BOTH late-minted keys.
    #[tokio::test]
    async fn generate_key_pair_cancel_after_entry_leaves_no_orphan() {
        let (mock, backend, ctx_mgr, ctx_id, session_vh) = generation_settlement_fixture().await;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        mock.set_mint_gate(entered_tx, release_rx);

        let rpc = {
            let (ctx_mgr, backend, ctx_id) = (ctx_mgr.clone(), backend.clone(), ctx_id.clone());
            tokio::spawn(async move {
                generate_key_pair_impl(
                    &HandlerContext::for_test(&ctx_mgr, &backend),
                    Request::new(pkcs11_proxy_ng_proto::GenerateKeyPairRequest {
                        client_context_id: ctx_id.0.clone(),
                        session_handle: session_vh,
                        mechanism: Some(parameterless_proto(
                            CkMechanismType::RSA_PKCS_KEY_PAIR_GEN,
                        )),
                        public_key_template: vec![],
                        private_key_template: vec![],
                        public_template_null: false,
                        private_template_null: false,
                    }),
                )
                .await
            })
        };
        let op = tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(Duration::from_secs(10)).expect("native entry observed")
        })
        .await
        .unwrap();
        assert_eq!(op, "generate_key_pair");
        rpc.abort();
        assert!(rpc.await.expect_err("aborted join must err").is_cancelled());
        release_tx.send(()).expect("parked worker alive");
        await_generation_settlement(&mock, 0, 2).await;
    }

    /// P2-13: cancelling DeriveKey after native entry destroys the
    /// late derived key; the base key survives.
    #[tokio::test]
    async fn derive_key_cancel_after_entry_leaves_no_orphan() {
        use pkcs11_proxy_ng_types::HkdfParams;

        let (mock, backend, ctx_mgr, ctx_id, session_vh) = generation_settlement_fixture().await;
        // Base key minted + mapped directly (public, so no login gate).
        let backend_session = ctx_mgr
            .get_context(&ctx_id, |ctx| ctx.session_handles.resolve(VirtualHandle(session_vh)))
            .await
            .unwrap()
            .unwrap();
        let base =
            mock.create_object(CkSessionHandle(backend_session.0), Some(&[])).expect("base key");
        let base_vh = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            VirtualHandle(session_vh),
            base,
            false,
            Some(false),
            Moment::now(),
        )
        .await;
        assert_eq!(mock.live_object_count(), 1, "only the base key exists");

        let mechanism = pkcs11_proxy_ng_proto::Mechanism::try_from(&CkMechanism {
            mechanism_type: CkMechanismType::HKDF_DERIVE,
            params: Some(CkMechanismParams::Hkdf(HkdfParams {
                extract: true,
                expand: true,
                prf_hash_mechanism: CkMechanismType::SHA256,
                salt_type: cryptoki_sys::CKF_HKDF_SALT_KEY as u64,
                salt_key_handle: CkObjectHandle(base_vh),
                salt_presence: PointerBytes::present_copy(&[]),
                info_presence: PointerBytes::present_copy(&[]),
            })),
        })
        .expect("hkdf mechanism converts");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        mock.set_mint_gate(entered_tx, release_rx);

        let rpc = {
            let (ctx_mgr, backend, ctx_id) = (ctx_mgr.clone(), backend.clone(), ctx_id.clone());
            tokio::spawn(async move {
                derive_key_impl(
                    &HandlerContext::for_test(&ctx_mgr, &backend),
                    Request::new(pkcs11_proxy_ng_proto::DeriveKeyRequest {
                        client_context_id: ctx_id.0.clone(),
                        session_handle: session_vh,
                        mechanism: Some(mechanism),
                        base_key_handle: base_vh,
                        template: vec![],
                        template_null: false,
                    }),
                )
                .await
            })
        };
        let op = tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(Duration::from_secs(10)).expect("native entry observed")
        })
        .await
        .unwrap();
        assert_eq!(op, "derive_key");
        rpc.abort();
        assert!(rpc.await.expect_err("aborted join must err").is_cancelled());
        release_tx.send(()).expect("parked worker alive");
        // Derived key destroyed once; base key untouched.
        await_generation_settlement(&mock, 1, 1).await;
    }

    /// P2-13: derive settlement extraction mirrors the adoption set —
    /// primary + SP800-108 additional + key-mat OUT handles on
    /// `CKR_OK`, and nothing at all on an inner error RV (output
    /// fields may echo caller input there).
    #[test]
    fn derive_minted_handles_mirrors_adoption_set() {
        use pkcs11_proxy_ng_backend::traits::CkDeriveKeyOutputResult;
        use pkcs11_proxy_ng_types::{Ssl3KeyMatParams, SslRandomData};

        let kdf = CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
            prf_type: CkMechanismType::SHA256,
            data_params_presence: PointerArray::present(Vec::new()),
            additional_derived_keys_presence: PointerArray::present(vec![
                Sp800108DerivedKey {
                    template_presence: PointerArray::present(Vec::new()),
                    key_handle: CkObjectHandle(0xC1),
                    ph_key_is_null: false,
                },
                Sp800108DerivedKey {
                    template_presence: PointerArray::present(Vec::new()),
                    key_handle: CkObjectHandle(0),
                    ph_key_is_null: true,
                },
            ]),
        });
        let ok = CkDeriveKeyOutputResult::ok(CkObjectHandle(0xAA), Some(kdf.clone()));
        assert_eq!(
            derive_minted_handles(&ok),
            vec![CkObjectHandle(0xAA), CkObjectHandle(0xC1), CkObjectHandle(0)],
            "extraction lists every OUT field; LateMintedObjects filters zeros"
        );

        let key_mat = CkMechanismParams::Ssl3KeyMat(Ssl3KeyMatParams {
            mac_size_bits: 128,
            key_size_bits: 128,
            iv_size_bits: 0,
            is_export: false,
            random_info: SslRandomData {
                client_random_presence: PointerBytes::present_copy(&[1; 32]),
                server_random_presence: PointerBytes::present_copy(&[2; 32]),
            },
            prf_hash_mechanism: CkMechanismType(0),
            client_mac_secret_handle: CkObjectHandle(0xA1),
            server_mac_secret_handle: CkObjectHandle(0),
            client_key_handle: CkObjectHandle(0xA2),
            server_key_handle: CkObjectHandle(0xA3),
            client_iv_presence: PointerBytes::present_copy(&[]),
            server_iv_presence: PointerBytes::present_copy(&[]),
            returned_key_material_is_null: false,
        });
        let ok = CkDeriveKeyOutputResult::ok(CkObjectHandle(0xAA), Some(key_mat));
        assert_eq!(
            derive_minted_handles(&ok),
            vec![
                CkObjectHandle(0xAA),
                CkObjectHandle(0xA1),
                CkObjectHandle(0),
                CkObjectHandle(0xA2),
                CkObjectHandle(0xA3),
            ],
            "extraction lists every OUT field; LateMintedObjects filters zeros"
        );

        // Inner error: mutated output params are still surfaced to the
        // caller by the handler, but no handle in them is trusted.
        let err = CkDeriveKeyOutputResult::error(CkRv::TEMPLATE_INCONSISTENT, Some(kdf));
        assert!(derive_minted_handles(&err).is_empty());
    }
}
