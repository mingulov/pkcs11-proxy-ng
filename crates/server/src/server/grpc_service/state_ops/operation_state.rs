// ADR-0013 §5: every `secret_to_plain` use in this file is a prost wire-encoding
// boundary (response/request construction); the standing justification lives in
// `secret_boundary` docs. No plain copy is retained past the enclosing encode.
use pkcs11_proxy_ng_proto::secret_boundary::secret_to_plain;
use std::sync::Arc;
use std::time::Duration;

use tonic::{Request, Response, Status};

use pkcs11_proxy_ng_backend::Pkcs11Backend;
use pkcs11_proxy_ng_types::{CkObjectHandle, CkRv, CkSessionHandle, SecretBytes};

use super::super::super::context_manager::{ClientContextId, ContextManager, MessageOperation};
use super::super::super::handle_map::{BackendHandle, VirtualHandle};
use super::super::ck_result_to_rv;
use super::super::service_utils::{
    check_sanitize, ck_rv_only, ensure_private_use_allowed, gate_object_handle, input_from_wire,
    resolve_session, spawn_backend, spawn_backend_with_optional_timeout,
};
use super::sealed_state::{self, Owner};
use crate::server::grpc_service::HandlerContext;

async fn resolve_state_handles(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    session_handle: u64,
    encryption_key_handle: u64,
    authentication_key_handle: u64,
) -> Result<(CkSessionHandle, CkObjectHandle, CkObjectHandle), CkRv> {
    // W1-L11-06: the session leg goes through the shared
    // service_utils::resolve_session (context-gone →
    // CRYPTOKI_NOT_INITIALIZED, unknown session → SESSION_HANDLE_INVALID).
    // The key legs keep their W1-C1-01 loud-fail mapping below.
    resolve_session(ctx_mgr, ctx_id, session_handle).await?;
    // Second transient read for the key legs. The session mapping is
    // re-checked here so a session evicted between the two reads still
    // fails closed with SESSION_HANDLE_INVALID (single-read semantics
    // preserved); a context lost between the reads maps to
    // CRYPTOKI_NOT_INITIALIZED exactly as the single read did.
    let resolved: Option<(Option<BackendHandle>, Option<BackendHandle>, Option<BackendHandle>)> =
        ctx_mgr
            .get_context(ctx_id, |ctx| {
                let session = VirtualHandle(session_handle);
                (
                    ctx.session_handles.resolve(session),
                    ctx.object_in_session(session, VirtualHandle(encryption_key_handle)),
                    ctx.object_in_session(session, VirtualHandle(authentication_key_handle)),
                )
            })
            .await;

    let Some((session, encryption_key, authentication_key)) = resolved else {
        return Err(CkRv::CRYPTOKI_NOT_INITIALIZED);
    };

    let backend_session = session.ok_or(CkRv::SESSION_HANDLE_INVALID)?;
    // W1-C1-01: unlike the sibling resolve paths, handle 0 is meaningful here
    // ("no key needed" per the C_SetOperationState contract), so the forward-0
    // convention would silently turn a bad wire handle into no-key. A
    // nonzero-but-unmapped wire handle fails loudly with the key-op
    // handle-invalid code instead; wire 0 stays no-key.
    let encryption_key = match encryption_key {
        Some(handle) => CkObjectHandle(handle.0 as u64),
        None if encryption_key_handle == 0 => CkObjectHandle(0),
        None => return Err(CkRv::KEY_HANDLE_INVALID),
    };
    let authentication_key = match authentication_key {
        Some(handle) => CkObjectHandle(handle.0 as u64),
        None if authentication_key_handle == 0 => CkObjectHandle(0),
        None => return Err(CkRv::KEY_HANDLE_INVALID),
    };

    Ok((CkSessionHandle(backend_session.0 as u64), encryption_key, authentication_key))
}

// NOTE: legacy per-op RPC (W1-L11-21 retention; see service.proto) — not used by the shim; NULL-input class not forwarded (ADR-0010 Scope 2 covers the *_exact paths).
pub(super) async fn get_operation_state(
    ctx_mgr: &Arc<ContextManager>,
    backend_ref: &Arc<dyn Pkcs11Backend>,
    request: Request<pkcs11_proxy_ng_proto::GetOperationStateRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::GetOperationStateResponse>, Status> {
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    let session =
        match super::super::service_utils::resolve_session(ctx_mgr, &ctx_id, req.session_handle)
            .await
        {
            Ok(session) => session,
            Err(error) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::GetOperationStateResponse {
                    ck_rv: error.0,
                    operation_state: vec![],
                }));
            }
        };

    let Some(owner) = Owner::of_session(ctx_mgr, &ctx_id, req.session_handle).await else {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GetOperationStateResponse {
            ck_rv: CkRv::SESSION_HANDLE_INVALID.0,
            operation_state: vec![],
        }));
    };
    let backend = backend_ref.clone();
    let result = spawn_backend(move || {
        backend.get_operation_state(session).and_then(|state| sealed_state::seal(&state, &owner))
    })
    .await?;
    let (ck_rv, operation_state) = ck_result_to_rv(result);

    Ok(Response::new(pkcs11_proxy_ng_proto::GetOperationStateResponse {
        ck_rv,
        operation_state: secret_to_plain(&operation_state.unwrap_or_default()),
    }))
}

pub(super) async fn set_operation_state(
    ctx: &HandlerContext,
    sanitize_inputs: bool,
    request: Request<pkcs11_proxy_ng_proto::SetOperationStateRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::SetOperationStateResponse>, Status> {
    set_operation_state_with_timeout(ctx, sanitize_inputs, request, None).await
}

async fn set_operation_state_with_timeout(
    ctx: &HandlerContext,
    sanitize_inputs: bool,
    request: Request<pkcs11_proxy_ng_proto::SetOperationStateRequest>,
    timeout_override: Option<Duration>,
) -> Result<Response<pkcs11_proxy_ng_proto::SetOperationStateResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    // T12: `SetOperationStateRequest` is `ZeroizeOnDrop`; take owned fields
    // out with `mem::take` instead of moving them.
    let mut req = request.into_inner();
    let ctx_id = ClientContextId(std::mem::take(&mut req.client_context_id));

    let (session, encryption_key, authentication_key) = match resolve_state_handles(
        ctx_mgr,
        &ctx_id,
        req.session_handle,
        req.encryption_key_handle,
        req.authentication_key_handle,
    )
    .await
    {
        Ok(handles) => handles,
        Err(error) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
                ck_rv: error.0,
            }));
        }
    };

    // D6(1): the embedded keys are USEd here; refuse private keys while the
    // caller is logically logged out (authn before the authz gate below).
    for (virtual_key, backend_key) in [
        (req.encryption_key_handle, encryption_key),
        (req.authentication_key_handle, authentication_key),
    ] {
        if backend_key.0 != 0
            && let Err(rv) = ensure_private_use_allowed(
                ctx,
                &ctx_id,
                req.session_handle,
                virtual_key,
                session,
                backend_key,
            )
            .await
        {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
                ck_rv: rv.0,
            }));
        }
    }

    // Gate the keys through the object and class grants. A denied key becomes 0,
    // which here would mean that the state needs no key: refuse it like an
    // unknown handle instead.
    if ctx.token_policy.per_object_active() || ctx.token_policy.per_class_active() {
        for (virtual_key, backend_key) in [
            (req.encryption_key_handle, encryption_key),
            (req.authentication_key_handle, authentication_key),
        ] {
            if backend_key.0 != 0
                && gate_object_handle(
                    ctx,
                    &ctx_id,
                    req.session_handle,
                    virtual_key,
                    BackendHandle(session.0),
                    backend_key,
                )
                .await
                .0 == 0
            {
                return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
                    ck_rv: CkRv::KEY_HANDLE_INVALID.0,
                }));
            }
        }
    }

    let operation_state = SecretBytes::new(std::mem::take(&mut req.operation_state));
    let operation_state_null_len = req.operation_state_null_len;
    // ADR-0010 sanitize_inputs: validate NULL operation_state pointer before backend call.
    if let Err(rv) = check_sanitize(sanitize_inputs, operation_state_null_len) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse { ck_rv: rv.0 }));
    }
    // A NULL pointer goes to the provider as it is.
    let operation_state = if operation_state_null_len.is_some() {
        operation_state
    } else {
        let Some(owner) = Owner::of_session(ctx_mgr, &ctx_id, req.session_handle).await else {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
                ck_rv: CkRv::SESSION_HANDLE_INVALID.0,
            }));
        };
        match operation_state.expose(|sealed| sealed_state::open(sealed, &owner)) {
            Ok(state) => state,
            Err(CkRv::SAVED_STATE_INVALID) => {
                let backend = backend_ref.clone();
                let refusal =
                    spawn_backend(move || Ok(sealed_state::refusal(&*backend, session))).await?;
                return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
                    ck_rv: refusal.unwrap_or_else(|rv| rv).0,
                }));
            }
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
                    ck_rv: rv.0,
                }));
            }
        }
    };
    let mut transitions = match ctx_mgr
        .begin_message_operation_transitions(
            &ctx_id,
            VirtualHandle(req.session_handle),
            &[
                MessageOperation::Encrypt,
                MessageOperation::Decrypt,
                MessageOperation::Sign,
                MessageOperation::Verify,
            ],
        )
        .await
    {
        Ok(transitions) => transitions,
        Err(error) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
                ck_rv: error.0,
            }));
        }
    };
    let backend = backend_ref.clone();
    let result = spawn_backend_with_optional_timeout(timeout_override, move || {
        for transition in &mut transitions {
            transition.mark_started();
        }
        let result = operation_state.expose(|raw| {
            backend.set_operation_state(
                session,
                input_from_wire(raw, operation_state_null_len),
                encryption_key,
                authentication_key,
            )
        });
        for transition in &mut transitions {
            transition.settle(&result, None);
        }
        result
    })
    .await?;

    Ok(Response::new(pkcs11_proxy_ng_proto::SetOperationStateResponse {
        ck_rv: ck_rv_only(result),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::handle_map::Moment;
    use pkcs11_proxy_ng_backend::{MockBackend, mock::MockMessageLifecycleAction};
    use pkcs11_proxy_ng_proto::convert::message_params::MessageParameterShape;
    use pkcs11_proxy_ng_types::{
        CkAttribute, CkAttributeType, CkAttributeValue, CkMechanismType, CkSessionFlags, CkSlotId,
    };

    /// A provider state as this client would have received it.
    fn sealed(owner: &ClientContextId, state: &[u8]) -> Vec<u8> {
        sealed_state::seal(&state.into(), &Owner::new(owner, 1)).unwrap().expose(<[u8]>::to_vec)
    }

    async fn setup_message_shapes() -> (
        Arc<ContextManager>,
        Arc<MockBackend>,
        Arc<dyn Pkcs11Backend>,
        ClientContextId,
        VirtualHandle,
    ) {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(1)], vec![CkMechanismType::RSA_PKCS]));
        mock.initialize().unwrap();
        let backend_session = mock.open_session(CkSlotId(1), CkSessionFlags::default()).unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let ctx_mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(1)),
                )
            })
            .await
            .unwrap();
        for operation in [
            MessageOperation::Encrypt,
            MessageOperation::Decrypt,
            MessageOperation::Sign,
            MessageOperation::Verify,
        ] {
            ctx_mgr
                .message_operation_lock(&ctx_id, virtual_session, operation)
                .await
                .unwrap()
                .lock()
                .await
                .shape = Some(MessageParameterShape::Unmodeled);
        }
        (ctx_mgr, mock, backend, ctx_id, virtual_session)
    }

    async fn message_shapes(
        ctx_mgr: &ContextManager,
        ctx_id: &ClientContextId,
        session: VirtualHandle,
    ) -> Vec<Option<MessageParameterShape>> {
        let mut shapes = Vec::new();
        for operation in [
            MessageOperation::Encrypt,
            MessageOperation::Decrypt,
            MessageOperation::Sign,
            MessageOperation::Verify,
        ] {
            shapes.push(
                ctx_mgr
                    .message_operation_lock(ctx_id, session, operation)
                    .await
                    .unwrap()
                    .lock()
                    .await
                    .shape,
            );
        }
        shapes
    }

    #[tokio::test]
    async fn successful_restore_clears_every_server_message_shape() {
        let (ctx_mgr, _mock, backend, ctx_id, virtual_session) = setup_message_shapes().await;
        let handler = HandlerContext::for_test(&ctx_mgr, &backend);

        let response = set_operation_state(
            &handler,
            false,
            Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: virtual_session.0,
                operation_state: sealed(&ctx_id, &[0xC9, 0xEA, 2]),
                encryption_key_handle: 0,
                authentication_key_handle: 0,
                operation_state_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(response.ck_rv, CkRv::OK.0);
        assert_eq!(message_shapes(&ctx_mgr, &ctx_id, virtual_session).await, vec![None; 4],);
    }

    #[tokio::test]
    async fn explicit_failed_restore_preserves_every_server_message_shape() {
        let (ctx_mgr, _mock, backend, ctx_id, virtual_session) = setup_message_shapes().await;
        let handler = HandlerContext::for_test(&ctx_mgr, &backend);

        let response = set_operation_state(
            &handler,
            false,
            Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: virtual_session.0,
                operation_state: sealed(&ctx_id, &[0xFF]),
                encryption_key_handle: 0,
                authentication_key_handle: 0,
                operation_state_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(response.ck_rv, CkRv::SAVED_STATE_INVALID.0);
        assert_eq!(
            message_shapes(&ctx_mgr, &ctx_id, virtual_session).await,
            vec![Some(MessageParameterShape::Unmodeled); 4],
        );
    }

    #[tokio::test]
    async fn unmapped_nonzero_state_key_handles_yield_key_handle_invalid() {
        // W1-C1-01: a nonzero-but-unmapped wire handle must fail loudly with
        // CKR_KEY_HANDLE_INVALID ("the specified key handle is not valid") instead
        // of being coerced to handle 0, which C_SetOperationState reads as "no key
        // needed". KEY (not OBJECT) because hEncryptionKey / hAuthenticationKey are
        // key handles — the key-op invalid code per the sibling resolve convention
        // (service_utils: "CKR_KEY_HANDLE_INVALID for key ops"). Wire 0 stays
        // no-key (covered by the zero-handle tests above).
        let (ctx_mgr, mock, backend, ctx_id, virtual_session) = setup_message_shapes().await;
        let handler = HandlerContext::for_test(&ctx_mgr, &backend);
        for (encryption_key_handle, authentication_key_handle) in
            [(0xDEAD_BEEFu64, 0u64), (0, 0xDEAD_BEEF), (0xDEAD_BEEF, 0xBEEF_DEAD)]
        {
            let calls_before = mock.message_lifecycle_call_count();
            let response = set_operation_state(
                &handler,
                false,
                Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                    client_context_id: ctx_id.0.clone(),
                    session_handle: virtual_session.0,
                    operation_state: sealed(&ctx_id, &[0xC9, 0xEA, 2]),
                    encryption_key_handle,
                    authentication_key_handle,
                    operation_state_null_len: None,
                }),
            )
            .await
            .unwrap()
            .into_inner();
            assert_eq!(
                response.ck_rv,
                CkRv::KEY_HANDLE_INVALID.0,
                "enc={encryption_key_handle:#x} auth={authentication_key_handle:#x}",
            );
            assert_eq!(
                mock.message_lifecycle_call_count(),
                calls_before,
                "invalid handles must fail before the backend call",
            );
        }
        assert_eq!(
            message_shapes(&ctx_mgr, &ctx_id, virtual_session).await,
            vec![Some(MessageParameterShape::Unmodeled); 4],
            "failed restore must preserve server message shapes",
        );
    }

    #[tokio::test]
    async fn t7_set_operation_state_rejects_unknown_session_and_context() {
        // W1-L11-06 characterization: the session leg of set_operation_state
        // must map unknown-context / unknown-session exactly like the shared
        // resolve_session. Must pass before AND after the resolver DRY.
        let (ctx_mgr, _mock, backend, ctx_id, _virtual_session) = setup_message_shapes().await;
        let handler = HandlerContext::for_test(&ctx_mgr, &backend);

        let response = set_operation_state(
            &handler,
            false,
            Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: 9_999_999,
                operation_state: sealed(&ctx_id, &[0xC9, 0xEA, 2]),
                encryption_key_handle: 0,
                authentication_key_handle: 0,
                operation_state_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(response.ck_rv, CkRv::SESSION_HANDLE_INVALID.0);

        let response = set_operation_state(
            &handler,
            false,
            Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                client_context_id: "t7-gone".into(),
                session_handle: 1,
                operation_state: sealed(&ctx_id, &[0xC9, 0xEA, 2]),
                encryption_key_handle: 0,
                authentication_key_handle: 0,
                operation_state_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(response.ck_rv, CkRv::CRYPTOKI_NOT_INITIALIZED.0);
    }

    #[tokio::test]
    async fn mapped_state_key_handles_pass_through() {
        // W1-C1-01 guard: mapped nonzero handles keep flowing to the backend.
        let (ctx_mgr, mock, backend, ctx_id, virtual_session) = setup_message_shapes().await;
        let handler = HandlerContext::for_test(&ctx_mgr, &backend);
        let virtual_encryption_key =
            crate::server::grpc_service::service_utils::register_session_object_handle(
                &ctx_mgr,
                &ctx_id,
                virtual_session,
                CkObjectHandle(0xE001),
                false,
                Some(false),
                Moment::now(),
            )
            .await;
        let virtual_authentication_key =
            crate::server::grpc_service::service_utils::register_session_object_handle(
                &ctx_mgr,
                &ctx_id,
                virtual_session,
                CkObjectHandle(0xA001),
                false,
                Some(false),
                Moment::now(),
            )
            .await;
        assert_ne!(virtual_encryption_key, 0);
        assert_ne!(virtual_authentication_key, 0);
        let calls_before = mock.message_lifecycle_call_count();
        let response = set_operation_state(
            &handler,
            false,
            Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: virtual_session.0,
                operation_state: sealed(&ctx_id, &[0xC9, 0xEA, 2]),
                encryption_key_handle: virtual_encryption_key,
                authentication_key_handle: virtual_authentication_key,
                operation_state_null_len: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(response.ck_rv, CkRv::OK.0);
        assert_eq!(
            mock.message_lifecycle_call_count(),
            calls_before + 1,
            "mapped handles must still reach the backend",
        );
        assert_eq!(
            message_shapes(&ctx_mgr, &ctx_id, virtual_session).await,
            vec![None; 4],
            "successful restore with keys clears server message shapes",
        );
    }

    /// A key that the policy denies must not turn into 0, which means that the
    /// state needs no key.
    #[tokio::test]
    async fn denied_state_keys_are_refused() {
        use crate::config::{
            AuthConfig, ExtractPolicyConfig, GrantSpec, ObjectAclSpec, PolicyEntry,
            RichGrantConfig, TokenAccessSpec,
        };
        const IDENTITY: &str = "x509:issuer=CN=Root CA;subject=CN=client";
        const SECRET_KEY: u64 = 4;
        let grant = |classes: Option<&str>, objects: Option<&str>| RichGrantConfig {
            token: "label:MockToken".into(),
            classes: classes.map(|class| vec![class.into()]),
            mechanisms: None,
            extract: ExtractPolicyConfig::Allow,
            objects: objects.map(|uid| vec![ObjectAclSpec::Bare(uid.into())]),
        };
        for grant in [grant(Some("private_key"), None), grant(None, Some("a1b2c3"))] {
            let case = format!("{grant:?}");
            let policy = crate::server::auth::policy::TokenPolicy::from_config(&AuthConfig {
                allow_all_authenticated: false,
                anonymous_principal: None,
                policy: vec![PolicyEntry {
                    identity: IDENTITY.into(),
                    tokens: TokenAccessSpec::Specific(vec![GrantSpec::Rich(grant)]),
                }],
            })
            .unwrap();
            let mock =
                Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::AES_CBC]));
            let backend: Arc<dyn Pkcs11Backend> = mock.clone();
            let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 4));
            let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
            ctx_mgr.register_slot(slot).await;
            ctx_mgr.cache_token_info(slot, "MockToken".into(), "0001".into());
            let session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
            let attribute = |attr_type, value| CkAttribute { attr_type, value: Some(value) };
            let key = mock
                .create_object(
                    session,
                    Some(&[
                        attribute(CkAttributeType::CLASS, CkAttributeValue::Ulong(SECRET_KEY)),
                        attribute(CkAttributeType::PRIVATE, CkAttributeValue::Bool(false)),
                    ]),
                )
                .unwrap();
            let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();
            // Known from a search, so not exempt as an object of its own.
            let (virtual_session, virtual_key) = ctx_mgr
                .get_context(&ctx_id, |c| {
                    let virtual_session = c.register_session(BackendHandle(session.0), slot);
                    (virtual_session, c.register_object(virtual_session, BackendHandle(key.0)))
                })
                .await
                .unwrap();
            let mut handler = HandlerContext::for_test(&ctx_mgr, &backend);
            handler.token_policy = Arc::new(policy);

            for (encryption_key_handle, authentication_key_handle) in
                [(virtual_key.0, 0), (0, virtual_key.0)]
            {
                let calls_before = mock.message_lifecycle_call_count();
                let response = set_operation_state(
                    &handler,
                    false,
                    Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                        client_context_id: ctx_id.0.clone(),
                        session_handle: virtual_session.0,
                        operation_state: sealed(&ctx_id, &[0xC9, 0xEA, 2]),
                        encryption_key_handle,
                        authentication_key_handle,
                        operation_state_null_len: None,
                    }),
                )
                .await
                .unwrap()
                .into_inner();
                assert_eq!(response.ck_rv, CkRv::KEY_HANDLE_INVALID.0, "{case}");
                assert_eq!(mock.message_lifecycle_call_count(), calls_before, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn restore_outcomes_settle_every_server_message_shape() {
        for (action, timeout, expected_rv, expected_shape) in [
            (
                MockMessageLifecycleAction::Return(CkRv::FUNCTION_FAILED),
                None,
                Some(CkRv::FUNCTION_FAILED),
                Some(MessageParameterShape::Unmodeled),
            ),
            (
                MockMessageLifecycleAction::Return(CkRv::DEVICE_ERROR),
                None,
                Some(CkRv::DEVICE_ERROR),
                None,
            ),
            (
                MockMessageLifecycleAction::Delay(std::time::Duration::from_millis(60), CkRv::OK),
                Some(std::time::Duration::from_millis(5)),
                Some(CkRv::FUNCTION_FAILED),
                None,
            ),
            (
                MockMessageLifecycleAction::Delay(
                    std::time::Duration::from_millis(60),
                    CkRv::FUNCTION_FAILED,
                ),
                Some(std::time::Duration::from_millis(5)),
                Some(CkRv::FUNCTION_FAILED),
                Some(MessageParameterShape::Unmodeled),
            ),
            (MockMessageLifecycleAction::Panic, None, None, None),
        ] {
            let (ctx_mgr, mock, backend, ctx_id, virtual_session) = setup_message_shapes().await;
            let handler = HandlerContext::for_test(&ctx_mgr, &backend);
            let calls_before = mock.message_lifecycle_call_count();
            mock.set_next_message_lifecycle_action(action);
            let response = set_operation_state_with_timeout(
                &handler,
                false,
                Request::new(pkcs11_proxy_ng_proto::SetOperationStateRequest {
                    client_context_id: ctx_id.0.clone(),
                    session_handle: virtual_session.0,
                    operation_state: sealed(&ctx_id, &[0xC9, 0xEA, 2]),
                    encryption_key_handle: 0,
                    authentication_key_handle: 0,
                    operation_state_null_len: None,
                }),
                timeout,
            )
            .await;
            match expected_rv {
                Some(expected) => {
                    assert_eq!(response.unwrap().into_inner().ck_rv, expected.0, "{action:?}",)
                }
                None => assert!(response.is_err(), "panic must be a transport error"),
            }
            let shapes = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                message_shapes(&ctx_mgr, &ctx_id, virtual_session),
            )
            .await
            .expect("provider transition must settle");
            assert_eq!(shapes, vec![expected_shape; 4], "{action:?}");
            assert_eq!(mock.message_lifecycle_call_count(), calls_before + 1);
        }
    }
}
