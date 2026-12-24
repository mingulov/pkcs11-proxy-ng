// ADR-0013 §5: every `secret_to_plain` use in this file is a prost wire-encoding
// boundary (response/request construction); the standing justification lives in
// `secret_boundary` docs. No plain copy is retained past the enclosing encode.
use pkcs11_proxy_ng_proto::secret_boundary::secret_to_plain;
use std::sync::Arc;
use std::time::Instant;

use tonic::{Request, Response, Status};

use pkcs11_proxy_ng_audit::EventClass;
use pkcs11_proxy_ng_types::shape_descriptors::Operation;
use pkcs11_proxy_ng_types::{CkObjectHandle, CkRv, SecretBytes};

use super::super::authorization::{UndeclaredClass, class_mint_permitted, mechanism_permitted};
use super::super::ck_result_to_rv;
use super::super::convert_template_opt;
use super::super::mechanism_handles::remap_mechanism_handles;
use super::super::mechanism_input::{
    check_operator_exclusion, current_registry_snapshot, daemon_validation_abis,
    sanitize_mechanism_input, validate_mechanism_transport,
};
use super::super::service_utils::{
    LateMintedObjects, ObjectMintCompletionOwner, check_sanitize, ensure_private_mint_allowed,
    input_from_wire, parse_mechanism, register_session_object_handle, resolve_session_and_key,
    spawn_backend, template_declares_private_object, template_declares_token_object,
};
use crate::server::context_manager::ClientContextId;
use crate::server::grpc_service::audit_events::emit_auth_event;
use crate::server::handle_map::VirtualHandle;

use crate::server::grpc_service::HandlerContext;

/// Share preparation and outcome auditing with both exact wrapping adapters.
// NOTE: legacy per-op RPC (W1-L11-21 retention; see service.proto) — not used by the shim; NULL-input class not forwarded (ADR-0010 Scope 2 covers the *_exact paths).
pub(crate) async fn wrap_key(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::WrapKeyRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::WrapKeyResponse>, Status> {
    let started = Instant::now();
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);
    let outcome = async {
        let p = match super::wrap_preparation::prepare_wrap(
            ctx,
            &ctx_id,
            req.session_handle,
            req.wrapping_key_handle,
            req.key_handle,
            req.mechanism,
        )
        .await?
        {
            Ok(p) => p,
            Err(rv) => return Ok(Err(rv)),
        };
        let backend = Arc::clone(&ctx.backend);
        // R20: p.mechanism arrives sanitized from prepare_wrap (the single
        // wrap funnel) — no downstream re-check before the backend call.
        spawn_backend(move || backend.wrap_key(p.session, &p.mechanism, p.wrapping_key, p.key))
            .await
    }
    .await;
    let result = super::super::audit_events::audit_key_outcome(
        ctx,
        &ctx_id,
        "C_WrapKey",
        req.session_handle,
        started,
        outcome,
        |_| CkRv::OK,
    )?;
    let (ck_rv, wrapped_key) = ck_result_to_rv(result);
    Ok(Response::new(pkcs11_proxy_ng_proto::WrapKeyResponse {
        ck_rv,
        wrapped_key: secret_to_plain(&wrapped_key.unwrap_or_default()),
    }))
}

/// Outer dispatcher: captures timing + identity, delegates to the impl, then
/// emits a fail-closed `KeyMgmt` audit record.
pub(crate) async fn unwrap_key(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::UnwrapKeyRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::UnwrapKeyResponse>, Status> {
    let started = Instant::now();
    let ctx_id = ClientContextId(request.get_ref().client_context_id.clone());
    let session_for_audit = Some(request.get_ref().session_handle);
    let response = unwrap_key_impl(ctx, request).await?;
    let ck_rv = response.get_ref().ck_rv;
    if emit_auth_event(
        ctx,
        &ctx_id,
        "C_UnwrapKey",
        EventClass::KeyMgmt,
        None,
        session_for_audit,
        ck_rv,
        started,
    )
    .is_err()
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
            ck_rv: CkRv::FUNCTION_FAILED.0,
            key_handle: 0,
        }));
    }
    Ok(response)
}

async fn unwrap_key_impl(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::UnwrapKeyRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::UnwrapKeyResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let sanitize_inputs = ctx.sanitize_inputs;
    // T12: `UnwrapKeyRequest` is `ZeroizeOnDrop`; take owned fields out
    // with `mem::take` instead of moving them.
    let mut req = request.into_inner();
    let ctx_id = ClientContextId(std::mem::take(&mut req.client_context_id));

    let (session, unwrapping_key) =
        match resolve_session_and_key(ctx, &ctx_id, req.session_handle, req.unwrapping_key_handle)
            .await
        {
            Ok(handles) => handles,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                    ck_rv: rv.0,
                    key_handle: 0,
                }));
            }
        };

    // S2 §6: single registry snapshot feeds exclusion and transport
    // validation for this request.
    let registry = match current_registry_snapshot(ctx) {
        Ok(registry) => registry,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
            }));
        }
    };
    let mechanism = match parse_mechanism(std::mem::take(&mut req.mechanism)) {
        Ok(mechanism) => mechanism,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
            }));
        }
    };
    // S2 §6: operator exclusion precedes authorization.
    if let Err(rv) = check_operator_exclusion(&registry, mechanism.mechanism_type) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
            ck_rv: rv.0,
            key_handle: 0,
        }));
    }

    // Mechanism policy gate (G3-PR3 Task 3): deny before backend call when the
    // principal's grant does not include this unwrapping mechanism.
    // W1-C1-13: the gate runs before remap on every init handler so identical
    // dual-defect requests yield the same RV regardless of op.
    if !mechanism_permitted(ctx, &ctx_id, req.session_handle, mechanism.mechanism_type).await {
        return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
            ck_rv: CkRv::MECHANISM_INVALID.0,
            key_handle: 0,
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
            return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
            }));
        }
    };
    // B1: remap object handles embedded in the mechanism parameters;
    // gate each through per-object authz when active (C1).
    let validated =
        match remap_mechanism_handles(ctx, &ctx_id, req.session_handle, session.0, validated).await
        {
            Ok(validated) => validated,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                    ck_rv: rv.0,
                    key_handle: 0,
                }));
            }
        };

    let template = match convert_template_opt(&req.template, req.template_null) {
        Ok(template) => template,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                ck_rv: rv,
                key_handle: 0,
            }));
        }
    };

    // A NULL template carries no attributes; classification treats it as empty.
    let template_view = template.as_deref().unwrap_or(&[]);

    // D6(1): refuse minting a private object while logically logged out.
    // (The private unwrapping key itself is refused by the USE check inside
    // resolve_session_and_key above.)
    if let Err(rv) =
        ensure_private_mint_allowed(ctx_mgr, &ctx_id, req.session_handle, template_view).await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
            ck_rv: rv.0,
            key_handle: 0,
        }));
    }

    // W1-L7-05: mint-time class gate, before the backend runs.
    if !class_mint_permitted(
        ctx,
        &ctx_id,
        req.session_handle,
        template_view,
        UndeclaredClass::Unknown,
    )
    .await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
            ck_rv: CkRv::ATTRIBUTE_VALUE_INVALID.0,
            key_handle: 0,
        }));
    }

    // An unwrapped key is a session object unless CKA_TOKEN is set (B2). The
    // privacy bit is recorded for the D6(1) USE enforcement.
    let is_token = template_declares_token_object(template_view);
    let is_private = template_declares_private_object(template_view);
    let virtual_session = VirtualHandle(req.session_handle);
    let wrapped_key = SecretBytes::new(std::mem::take(&mut req.wrapped_key));
    let wrapped_key_null_len = req.wrapped_key_null_len;
    // ADR-0010 sanitize_inputs: validate NULL wrapped_key pointer before backend call.
    if let Err(rv) = check_sanitize(sanitize_inputs, wrapped_key_null_len) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
            ck_rv: rv.0,
            key_handle: 0,
        }));
    }
    let backend = Arc::clone(backend_ref);
    // R20 (S2 §6): optional sanitizer between remap and backend call.
    let validated = match sanitize_mechanism_input(ctx.sanitize_inputs, validated) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                ck_rv: rv.0,
                key_handle: 0,
            }));
        }
    };
    // P2-13: own the late result until registration adopts the key.
    let (completion_tx, mut completion_owner) =
        ObjectMintCompletionOwner::arm_for_session(ctx_mgr, backend_ref, session);
    let result = spawn_backend(move || {
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let outcome = wrapped_key.expose(|raw| {
            backend.unwrap_key(
                session,
                &validated,
                unwrapping_key,
                input_from_wire(raw, wrapped_key_null_len),
                template.as_deref(),
            )
        });
        let captured = capture.captured();
        drop(capture);
        let _ = completion_tx.send(match &outcome {
            Ok(object) => Ok(LateMintedObjects::from_captured(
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
        Ok(object) => {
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
            Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                ck_rv: CkRv::OK.0,
                key_handle,
            }))
        }
        Err(error) => {
            completion_owner.settle_on_error();
            Ok(Response::new(pkcs11_proxy_ng_proto::UnwrapKeyResponse {
                ck_rv: error.0,
                key_handle: 0,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tonic::Request;

    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    use pkcs11_proxy_ng_types::*;

    use crate::config::{
        AuthConfig, ExtractPolicyConfig, GrantSpec, ObjectAclRichConfig, ObjectAclSpec,
        PolicyEntry, RichGrantConfig, TokenAccessSpec,
    };
    use crate::server::auth::policy::TokenPolicy;
    use crate::server::context_manager::{ClientContextId, ContextManager, ObjectMetadata};
    use crate::server::grpc_service::HandlerContext;
    use crate::server::handle_map::{BackendHandle, Moment};

    const MTLS_IDENTITY: &str = "x509:issuer=CN=Root CA;subject=CN=client";

    fn deny_policy() -> TokenPolicy {
        TokenPolicy::from_config(&AuthConfig {
            allow_all_authenticated: false,
            anonymous_principal: None,
            policy: vec![PolicyEntry {
                identity: MTLS_IDENTITY.into(),
                tokens: TokenAccessSpec::Specific(vec![GrantSpec::Rich(RichGrantConfig {
                    token: "label:MockToken".into(),
                    classes: None,
                    mechanisms: None,
                    extract: ExtractPolicyConfig::Deny,
                    objects: None,
                })]),
            }],
        })
        .unwrap()
    }

    fn allow_policy() -> TokenPolicy {
        TokenPolicy::from_config(&AuthConfig {
            allow_all_authenticated: false,
            anonymous_principal: None,
            policy: vec![PolicyEntry {
                identity: MTLS_IDENTITY.into(),
                tokens: TokenAccessSpec::Specific(vec![GrantSpec::Bare("label:MockToken".into())]),
            }],
        })
        .unwrap()
    }

    async fn setup(
        policy: TokenPolicy,
        identity: Option<String>,
    ) -> (HandlerContext, ClientContextId, u64) {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let ctx_id = ctx_mgr.create_context(identity).await.unwrap();
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(
                    BackendHandle(1),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );

        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = Arc::new(policy);
        (ctx, ctx_id, session_vh.0)
    }

    fn wrap_request(
        ctx_id: &ClientContextId,
        session_handle: u64,
    ) -> pkcs11_proxy_ng_proto::WrapKeyRequest {
        pkcs11_proxy_ng_proto::WrapKeyRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle,
            mechanism: Some(pkcs11_proxy_ng_proto::Mechanism {
                mechanism_type: CkMechanismType::RSA_PKCS.0,
                params: None,
                parameter_encoding_version: 0,
            }),
            wrapping_key_handle: 0,
            key_handle: 0,
        }
    }

    #[tokio::test]
    async fn wrap_key_denied_with_extract_deny_grant() {
        let (ctx, ctx_id, session_handle) = setup(deny_policy(), Some(MTLS_IDENTITY.into())).await;

        let response = super::wrap_key(&ctx, Request::new(wrap_request(&ctx_id, session_handle)))
            .await
            .unwrap();

        assert_eq!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "C_WrapKey with extract=Deny must return KEY_FUNCTION_NOT_PERMITTED"
        );
    }

    #[tokio::test]
    async fn wrap_key_proceeds_with_extract_allow_grant() {
        let (ctx, ctx_id, session_handle) = setup(allow_policy(), Some(MTLS_IDENTITY.into())).await;

        let response = super::wrap_key(&ctx, Request::new(wrap_request(&ctx_id, session_handle)))
            .await
            .unwrap();

        // The MockBackend will fail (no real objects), but it must NOT be
        // KEY_FUNCTION_NOT_PERMITTED — the gate must not block an allowed principal.
        assert_ne!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "C_WrapKey with extract=Allow must reach the backend"
        );
    }

    #[tokio::test]
    async fn wrap_key_unauthenticated_proceeds() {
        // No identity → unauthenticated; extract-deny is opt-in so must pass through.
        let policy = deny_policy();
        let (ctx, ctx_id, session_handle) = setup(policy, None).await;

        let response = super::wrap_key(&ctx, Request::new(wrap_request(&ctx_id, session_handle)))
            .await
            .unwrap();

        assert_ne!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "unauthenticated peer must not be blocked by extract-deny"
        );
    }

    // -----------------------------------------------------------------------
    // Per-object extract override tests (Task 4)
    // -----------------------------------------------------------------------

    /// Build a policy where the grant's extract is `grant_extract` and the
    /// object at `object_uid_hex` has a per-object extract override of
    /// `per_object_extract`.
    fn per_object_policy(
        grant_extract: ExtractPolicyConfig,
        object_uid_hex: &str,
        per_object_extract: Option<ExtractPolicyConfig>,
    ) -> TokenPolicy {
        TokenPolicy::from_config(&AuthConfig {
            allow_all_authenticated: false,
            anonymous_principal: None,
            policy: vec![PolicyEntry {
                identity: MTLS_IDENTITY.into(),
                tokens: TokenAccessSpec::Specific(vec![GrantSpec::Rich(RichGrantConfig {
                    token: "label:MockToken".into(),
                    classes: None,
                    mechanisms: None,
                    extract: grant_extract,
                    objects: Some(vec![ObjectAclSpec::Rich(ObjectAclRichConfig {
                        id: object_uid_hex.into(),
                        extract: per_object_extract,
                    })]),
                })]),
            }],
        })
        .unwrap()
    }

    /// Setup helper that also registers an object handle and pre-populates the
    /// metadata cache for it. Returns `(ctx, ctx_id, session_vh.0, object_vh.0)`.
    async fn setup_with_object(
        policy: TokenPolicy,
        identity: Option<String>,
        object_uid: Vec<u8>,
    ) -> (HandlerContext, ClientContextId, u64, u64) {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let ctx_id = ctx_mgr.create_context(identity).await.unwrap();
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(
                    BackendHandle(1),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );

        // Register a virtual object handle and cache its metadata so
        // `resolve_uid_for_extract` can resolve it without a backend round-trip.
        let object_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| ctx.map_test_object(BackendHandle(2)))
            .await
            .unwrap();
        ctx_mgr
            .cache_object_metadata(
                &ctx_id,
                object_vh.0,
                ObjectMetadata {
                    unique_id: Some(object_uid.into()),
                    class: Some(CkObjectClass::SECRET_KEY),
                    is_token: false,
                },
                ctx_mgr.begin_metadata_read(),
            )
            .await;

        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = Arc::new(policy);
        (ctx, ctx_id, session_vh.0, object_vh.0)
    }

    /// Build a WrapKeyRequest that targets a specific key handle.
    fn wrap_request_with_key(
        ctx_id: &ClientContextId,
        session_handle: u64,
        key_handle: u64,
    ) -> pkcs11_proxy_ng_proto::WrapKeyRequest {
        pkcs11_proxy_ng_proto::WrapKeyRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle,
            mechanism: Some(pkcs11_proxy_ng_proto::Mechanism {
                mechanism_type: CkMechanismType::RSA_PKCS.0,
                params: None,
                parameter_encoding_version: 0,
            }),
            wrapping_key_handle: 0,
            key_handle,
        }
    }

    #[tokio::test]
    async fn wrap_key_per_object_deny_blocks_when_grant_allows() {
        // Grant-level extract=Allow, but the specific key object has a per-object
        // Deny override → must be rejected.
        const OBJ_UID_HEX: &str = "aabbcc";
        let uid = hex::decode(OBJ_UID_HEX).unwrap();
        let policy = per_object_policy(
            ExtractPolicyConfig::Allow,
            OBJ_UID_HEX,
            Some(ExtractPolicyConfig::Deny),
        );
        let (ctx, ctx_id, session_handle, key_handle) =
            setup_with_object(policy, Some(MTLS_IDENTITY.into()), uid).await;

        let response = super::wrap_key(
            &ctx,
            Request::new(wrap_request_with_key(&ctx_id, session_handle, key_handle)),
        )
        .await
        .unwrap();

        assert_eq!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "per-object Deny override must block wrap even when grant-level allows"
        );
    }

    #[tokio::test]
    async fn wrap_key_per_object_allow_overrides_grant_deny() {
        // Grant-level extract=Deny, but the specific key object has a per-object
        // Allow override → must be permitted (reaches the backend).
        const OBJ_UID_HEX: &str = "112233";
        let uid = hex::decode(OBJ_UID_HEX).unwrap();
        let policy = per_object_policy(
            ExtractPolicyConfig::Deny,
            OBJ_UID_HEX,
            Some(ExtractPolicyConfig::Allow),
        );
        let (ctx, ctx_id, session_handle, key_handle) =
            setup_with_object(policy, Some(MTLS_IDENTITY.into()), uid).await;

        let response = super::wrap_key(
            &ctx,
            Request::new(wrap_request_with_key(&ctx_id, session_handle, key_handle)),
        )
        .await
        .unwrap();

        assert_ne!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "per-object Allow override must permit wrap even when grant-level denies"
        );
    }

    #[tokio::test]
    async fn wrap_key_per_object_none_inherits_grant_deny() {
        // Object in the list with extract=None → inherits grant-level Deny → blocked.
        const OBJ_UID_HEX: &str = "deadbe";
        let uid = hex::decode(OBJ_UID_HEX).unwrap();
        let policy = per_object_policy(ExtractPolicyConfig::Deny, OBJ_UID_HEX, None);
        let (ctx, ctx_id, session_handle, key_handle) =
            setup_with_object(policy, Some(MTLS_IDENTITY.into()), uid).await;

        let response = super::wrap_key(
            &ctx,
            Request::new(wrap_request_with_key(&ctx_id, session_handle, key_handle)),
        )
        .await
        .unwrap();

        assert_eq!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "per-object None override must inherit grant-level Deny"
        );
    }

    #[tokio::test]
    async fn wrap_key_per_object_none_inherits_grant_allow() {
        // Object in the list with extract=None → inherits grant-level Allow → permitted.
        const OBJ_UID_HEX: &str = "cafebb";
        let uid = hex::decode(OBJ_UID_HEX).unwrap();
        let policy = per_object_policy(ExtractPolicyConfig::Allow, OBJ_UID_HEX, None);
        let (ctx, ctx_id, session_handle, key_handle) =
            setup_with_object(policy, Some(MTLS_IDENTITY.into()), uid).await;

        let response = super::wrap_key(
            &ctx,
            Request::new(wrap_request_with_key(&ctx_id, session_handle, key_handle)),
        )
        .await
        .unwrap();

        assert_ne!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "per-object None override must inherit grant-level Allow"
        );
    }

    #[tokio::test]
    async fn wrap_key_unauthenticated_bypasses_per_object_deny() {
        // Unauthenticated peer: per-object deny is irrelevant; must pass through.
        const OBJ_UID_HEX: &str = "ff0011";
        let uid = hex::decode(OBJ_UID_HEX).unwrap();
        let policy = per_object_policy(
            ExtractPolicyConfig::Deny,
            OBJ_UID_HEX,
            Some(ExtractPolicyConfig::Deny),
        );
        // No identity → unauthenticated; per-object extract is opt-in for
        // authenticated identities only.
        let (ctx, ctx_id, session_handle, key_handle) = setup_with_object(policy, None, uid).await;

        let response = super::wrap_key(
            &ctx,
            Request::new(wrap_request_with_key(&ctx_id, session_handle, key_handle)),
        )
        .await
        .unwrap();

        assert_ne!(
            response.into_inner().ck_rv,
            CkRv::KEY_FUNCTION_NOT_PERMITTED.0,
            "unauthenticated peer must bypass per-object extract deny"
        );
    }

    fn mechanism_grant_policy(allowed_mechs: Vec<String>) -> TokenPolicy {
        TokenPolicy::from_config(&AuthConfig {
            allow_all_authenticated: false,
            anonymous_principal: None,
            policy: vec![PolicyEntry {
                identity: MTLS_IDENTITY.into(),
                tokens: TokenAccessSpec::Specific(vec![GrantSpec::Rich(RichGrantConfig {
                    token: "label:MockToken".into(),
                    classes: None,
                    mechanisms: Some(allowed_mechs),
                    extract: ExtractPolicyConfig::Allow,
                    objects: None,
                })]),
            }],
        })
        .unwrap()
    }

    /// W1-C1-13 (wrap pin): the shared `prepare_wrap` admission must also
    /// answer CKR_MECHANISM_INVALID for a dual defect (denied mechanism +
    /// unresolvable embedded handle), matching every other init handler.
    #[tokio::test]
    async fn c1_13_dual_defect_returns_mechanism_invalid_on_wrap_key() {
        let (ctx, ctx_id, session_handle) =
            setup(mechanism_grant_policy(vec!["CKM_RSA_PKCS".into()]), Some(MTLS_IDENTITY.into()))
                .await;
        let ck = CkMechanism {
            mechanism_type: CkMechanismType::HKDF_DERIVE,
            params: Some(CkMechanismParams::Hkdf(HkdfParams {
                extract: true,
                expand: true,
                prf_hash_mechanism: CkMechanismType(0),
                salt_type: 0,
                salt_key_handle: CkObjectHandle(0xDEAD_BEEF),
                salt_presence: PointerBytes::present_copy(&[]),
                info_presence: PointerBytes::present_copy(&[]),
            })),
        };
        let req = pkcs11_proxy_ng_proto::WrapKeyRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle,
            mechanism: Some(
                pkcs11_proxy_ng_proto::Mechanism::try_from(&ck).expect("HKDF must convert"),
            ),
            wrapping_key_handle: 0,
            key_handle: 0,
        };
        let response = super::wrap_key(&ctx, Request::new(req)).await.unwrap().into_inner();
        assert_eq!(
            response.ck_rv,
            CkRv::MECHANISM_INVALID.0,
            "denied mechanism must win over the bad embedded handle (permitted-before-remap)"
        );
    }

    /// P2-13: cancelling UnwrapKey after native entry destroys the
    /// late-unwrapped key exactly once; the unwrapping key survives.
    #[tokio::test]
    async fn unwrap_key_cancel_after_entry_leaves_no_orphan() {
        use crate::server::grpc_service::service_utils::register_session_object_handle;
        use crate::server::handle_map::VirtualHandle;

        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        mock.initialize().unwrap();
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let unwrapping = mock.create_object(backend_session, Some(&[])).unwrap();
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
        let unwrapping_vh = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            VirtualHandle(session_vh.0),
            unwrapping,
            false,
            Some(false),
            Moment::now(),
        )
        .await;
        assert_eq!(mock.live_object_count(), 1, "only the unwrapping key exists");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        mock.set_mint_gate(entered_tx, release_rx);

        let rpc = {
            let (ctx_mgr, backend, ctx_id) = (ctx_mgr.clone(), backend.clone(), ctx_id.clone());
            tokio::spawn(async move {
                super::unwrap_key_impl(
                    &HandlerContext::for_test(&ctx_mgr, &backend),
                    Request::new(pkcs11_proxy_ng_proto::UnwrapKeyRequest {
                        client_context_id: ctx_id.0.clone(),
                        session_handle: session_vh.0,
                        mechanism: Some(
                            pkcs11_proxy_ng_proto::Mechanism::try_from(&CkMechanism {
                                mechanism_type: CkMechanismType::RSA_PKCS,
                                params: None,
                            })
                            .expect("parameterless mechanism converts"),
                        ),
                        unwrapping_key_handle: unwrapping_vh,
                        wrapped_key: vec![7; 16],
                        template: vec![],
                        template_null: false,
                        wrapped_key_null_len: None,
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
        assert_eq!(op, "unwrap_key");
        rpc.abort();
        assert!(rpc.await.expect_err("aborted join must err").is_cancelled());
        release_tx.send(()).expect("parked worker alive");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if mock.live_object_count() == 1 && mock.destroy_call_count() == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for mint settlement: live={} destroys={} (want live=1 destroys=1)",
                mock.live_object_count(),
                mock.destroy_call_count()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
