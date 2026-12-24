use tonic::{Request, Response, Status};

use pkcs11_proxy_ng_types::{CkAttribute, CkAttributeType, CkAttributeValue, CkRv};

use super::super::super::context_manager::{ClientContextId, ObjectDestroyStart};
use super::super::super::handle_map::{BackendHandle, VirtualHandle};
use super::super::HandlerContext;
use super::super::convert_template_opt;
use super::super::service_utils::{
    LateMintedObjects, ObjectMintCompletionOwner, backend_object_token_state, backend_timeout,
    ck_rv_only, ensure_private_mint_allowed, object_is_private, register_session_object_handle,
    resolve_session, resolve_session_and_object, spawn_backend, template_declares_private_object,
    template_declares_token_object, template_has_private_attr,
};

pub(super) async fn create_object(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::CreateObjectRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::CreateObjectResponse>, Status> {
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    let session = match resolve_session(&ctx.context_manager, &ctx_id, req.session_handle).await {
        Ok(session) => session,
        Err(error) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::CreateObjectResponse {
                ck_rv: error.0,
                object_handle: 0,
            }));
        }
    };

    let template = match convert_template_opt(&req.template, req.template_null) {
        Ok(template) => template,
        Err(error) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::CreateObjectResponse {
                ck_rv: error,
                object_handle: 0,
            }));
        }
    };

    // A NULL template carries no attributes; classification treats it as empty.
    let template_view = template.as_deref().unwrap_or(&[]);

    // D6(1): refuse minting a private object while logically logged out.
    if let Err(rv) = ensure_private_mint_allowed(
        &ctx.context_manager,
        &ctx_id,
        req.session_handle,
        template_view,
    )
    .await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::CreateObjectResponse {
            ck_rv: rv.0,
            object_handle: 0,
        }));
    }

    // W1-L7-05: mint-time class gate — a class-confined principal must not
    // persist a denied-class object (the USE-time gate alone leaves the
    // object on the token). Denied before the backend runs.
    if !super::super::authorization::class_mint_permitted(
        ctx,
        &ctx_id,
        req.session_handle,
        template_view,
        super::super::authorization::UndeclaredClass::ProviderDecides,
    )
    .await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::CreateObjectResponse {
            ck_rv: CkRv::ATTRIBUTE_VALUE_INVALID.0,
            object_handle: 0,
        }));
    }

    // Classify before the template is moved into the backend call: a session
    // object's handle is evicted when its session closes; a token object's
    // handle persists across sessions (B2). The privacy bit is recorded for
    // the D6(1) USE enforcement.
    let is_token_object = template_declares_token_object(template_view);
    let is_private = template_declares_private_object(template_view);
    let virtual_session = VirtualHandle(req.session_handle);
    // P2-13: own the late result. On timeout/cancel before the awaited
    // result is consumed the owner destroys the late-minted object; no
    // `.await` may sit between the `spawn_backend` return and the
    // settle calls below (disarm/settle atomic with consumption).
    let (completion_tx, mut completion_owner) =
        ObjectMintCompletionOwner::arm_for_session(&ctx.context_manager, &ctx.backend, session);
    let backend = ctx.backend.clone();
    let result = spawn_backend(move || {
        // Atomic mint capture: begun on this minting thread BEFORE
        // the backend call, so the payload binds exactly this mint's
        // lifetimes even under later handle reuse.
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let outcome = backend.create_object(session, template.as_deref());
        let captured = capture.captured();
        drop(capture);
        let _ = completion_tx.send(match &outcome {
            Ok(object) => Ok(LateMintedObjects::from_captured(session, [*object], &captured)),
            Err(rv) => Err(*rv),
        });
        outcome
    })
    .await?;

    match result {
        Ok(object) => {
            let object_handle = register_session_object_handle(
                &ctx.context_manager,
                &ctx_id,
                virtual_session,
                object,
                is_token_object,
                Some(is_private),
                completion_owner.armed_at(),
            )
            .await;
            // Adopted: disarm. A zero handle means the context is gone
            // and nobody adopted the object — stay armed so the owner
            // destroys it instead of leaking it on the token.
            if object_handle != 0 {
                completion_owner.disarm();
            }
            Ok(Response::new(pkcs11_proxy_ng_proto::CreateObjectResponse {
                ck_rv: CkRv::OK.0,
                object_handle,
            }))
        }
        Err(error) => {
            completion_owner.settle_on_error();
            Ok(Response::new(pkcs11_proxy_ng_proto::CreateObjectResponse {
                ck_rv: error.0,
                object_handle: 0,
            }))
        }
    }
}

/// Only one explicitly encoded CK_BBOOL is reliable fallback evidence.
/// Duplicate, absent, NULL, wrong-width, and non-boolean values remain unknown;
/// the template itself is still forwarded verbatim for the provider to decide.
fn explicit_copy_token_flag(template: &[CkAttribute]) -> Option<bool> {
    let mut attributes = template.iter().filter(|attr| attr.attr_type == CkAttributeType::TOKEN);
    let value = attributes.next()?.value.as_ref()?;
    if attributes.next().is_some() {
        return None;
    }
    match value {
        CkAttributeValue::Bool(token) => Some(*token),
        CkAttributeValue::Bytes(bytes) | CkAttributeValue::String(bytes) => {
            bytes.expose(|raw| match raw {
                [0] => Some(false),
                [1] => Some(true),
                _ => None,
            })
        }
        _ => None,
    }
}

pub(super) async fn copy_object(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::CopyObjectRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::CopyObjectResponse>, Status> {
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    let (session, object) =
        match resolve_session_and_object(ctx, &ctx_id, req.session_handle, req.object_handle).await
        {
            Ok(handles) => handles,
            Err(error) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::CopyObjectResponse {
                    ck_rv: error.0,
                    new_object_handle: 0,
                }));
            }
        };

    let template = match convert_template_opt(&req.template, req.template_null) {
        Ok(template) => template,
        Err(error) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::CopyObjectResponse {
                ck_rv: error,
                new_object_handle: 0,
            }));
        }
    };

    // A NULL template carries no attributes; classification treats it as empty.
    let template_view = template.as_deref().unwrap_or(&[]);

    // D6(1): refuse copying TO a private object while logically logged out.
    // (Copying FROM a private source is refused by the USE check inside
    // resolve_session_and_object above.)
    if let Err(rv) = ensure_private_mint_allowed(
        &ctx.context_manager,
        &ctx_id,
        req.session_handle,
        template_view,
    )
    .await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::CopyObjectResponse {
            ck_rv: rv.0,
            new_object_handle: 0,
        }));
    }

    // W1-L7-05: mint-time class gate (see create_object). A copy without a
    // class override inherits its (USE-allowed) source's class.
    if !super::super::authorization::class_mint_permitted(
        ctx,
        &ctx_id,
        req.session_handle,
        template_view,
        super::super::authorization::UndeclaredClass::ProviderDecides,
    )
    .await
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::CopyObjectResponse {
            ck_rv: CkRv::ATTRIBUTE_VALUE_INVALID.0,
            new_object_handle: 0,
        }));
    }

    let token_override = explicit_copy_token_flag(template_view);
    // The copy's privacy, computed before the template moves into the backend
    // call: template-declared when present (an explicit CKA_PRIVATE=False
    // makes a public copy even of a private source), else inherited from the
    // source object (our recorded bit, else one read-only backend probe) so
    // later USE of the copy needs no probe.
    let new_is_private = if template_has_private_attr(template_view) {
        template_declares_private_object(template_view)
    } else {
        object_is_private(ctx, &ctx_id, req.object_handle, session, object).await
    };
    let virtual_session = VirtualHandle(req.session_handle);
    // P2-13: own the late result. The owner stays armed across the
    // post-`Ok` token-state probe below — cancellation during that
    // await must not orphan the already-minted copy.
    let (completion_tx, mut completion_owner) =
        ObjectMintCompletionOwner::arm_for_session(&ctx.context_manager, &ctx.backend, session);
    let backend = ctx.backend.clone();
    let result = spawn_backend(move || {
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let outcome = backend.copy_object(session, object, template.as_deref());
        let captured = capture.captured();
        drop(capture);
        let _ = completion_tx.send(match &outcome {
            Ok(new_object) => {
                Ok(LateMintedObjects::from_captured(session, [*new_object], &captured))
            }
            Err(rv) => Err(*rv),
        });
        outcome
    })
    .await?;

    match result {
        Ok(new_object) => {
            // Copy templates inherit omitted attributes; unlike creation, an
            // absent CKA_TOKEN is not false. Classify the actual copied object
            // so explicit overrides and discovered source handles work alike.
            // Unknown metadata falls back only to a valid explicit CK_BBOOL.
            // A positively observed false always wins over a true override.
            // With neither evidence, retain conservative session ownership;
            // never replace native success or lose the new virtual handle.
            let is_token = backend_object_token_state(ctx, session, new_object)
                .await
                .or(token_override)
                .unwrap_or(false);
            let new_object_handle = register_session_object_handle(
                &ctx.context_manager,
                &ctx_id,
                virtual_session,
                new_object,
                is_token,
                Some(new_is_private),
                completion_owner.armed_at(),
            )
            .await;
            // Adopted: disarm. Zero (context gone) stays armed so the
            // owner destroys the unadopted copy (see create_object).
            if new_object_handle != 0 {
                completion_owner.disarm();
            }
            Ok(Response::new(pkcs11_proxy_ng_proto::CopyObjectResponse {
                ck_rv: CkRv::OK.0,
                new_object_handle,
            }))
        }
        Err(error) => {
            completion_owner.settle_on_error();
            Ok(Response::new(pkcs11_proxy_ng_proto::CopyObjectResponse {
                ck_rv: error.0,
                new_object_handle: 0,
            }))
        }
    }
}

pub(super) async fn destroy_object(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::DestroyObjectRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::DestroyObjectResponse>, Status> {
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    let failed =
        |rv: CkRv| Ok(Response::new(pkcs11_proxy_ng_proto::DestroyObjectResponse { ck_rv: rv.0 }));
    // Wait at most as long as for a provider call that does not return.
    let deadline = tokio::time::Instant::now() + backend_timeout();
    let (session, object, destroy) = loop {
        let (session, object) =
            match resolve_session_and_object(ctx, &ctx_id, req.session_handle, req.object_handle)
                .await
            {
                Ok(handles) => handles,
                Err(error) => return failed(error),
            };
        // An unknown handle: the provider decides the error.
        if object.0 == 0 {
            break (session, object, None);
        }
        match ctx.context_manager.begin_object_destroy(
            &ctx_id,
            VirtualHandle(req.object_handle),
            BackendHandle(object.0),
        ) {
            ObjectDestroyStart::Started(destroy) => break (session, object, Some(destroy)),
            ObjectDestroyStart::Stale => {}
            ObjectDestroyStart::Busy(mut running) => {
                if tokio::time::timeout_at(deadline, running.changed()).await.is_err() {
                    return failed(CkRv::FUNCTION_FAILED);
                }
            }
        }
    };

    // On success, evict the virtual→backend mapping, the cached unique ID, the
    // created-set entry, the recorded privacy bit, and all cached attribute
    // entries so a recycled virtual handle cannot alias stale data, inherit
    // created-status or privacy, or serve stale coalesced attributes for the
    // now-destroyed object (B2, G3, G3-PR3 Task 2, R2 I1, D6(1)). The eviction
    // broadcasts to EVERY context (review F-02): the destroyed backend object is
    // gone globally, so a mapping left in another context would alias the next
    // object the provider mints under the recycled number (cross-context ABA).
    // It also revokes the daemon-wide authz generation (W1-L13-18): the freed
    // backend handle may be recycled by another context's create, which must
    // invalidate every context's cached token-object metadata.
    let backend = ctx.backend.clone();
    let result = spawn_backend(move || {
        let result = backend.destroy_object(session, object);
        if let Some(destroy) = destroy
            && result.is_ok()
        {
            destroy.succeeded(|| {
                !backend.tracks_object_lifetimes()
                    || backend.object_lifetime(session, object).is_some()
            });
        }
        result
    })
    .await?;

    Ok(Response::new(pkcs11_proxy_ng_proto::DestroyObjectResponse { ck_rv: ck_rv_only(result) }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tonic::Request;

    use pkcs11_proxy_ng_backend::mock::MockAttributeSlot;
    use pkcs11_proxy_ng_backend::{DestroyPause, MockBackend, Pkcs11Backend};
    use pkcs11_proxy_ng_types::*;

    use crate::server::context_manager::{
        CachedAttr, ClientContextId, ContextManager, ObjectDestroyStart, ObjectMetadata,
    };
    use crate::server::grpc_service::HandlerContext;
    use crate::server::handle_map::{BackendHandle, BackendObject, Moment};

    /// I1: a successful C_DestroyObject must evict all attr_cache entries for the
    /// destroyed virtual object handle so the coalescer cannot serve stale cached
    /// attributes via a recycled virtual handle (R2 I1 fix).
    #[tokio::test]
    async fn destroy_object_evicts_attr_cache_entry() {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        // Open a real backend session and create an object.
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();

        // Set up ContextManager with virtual slot, session, and object.
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();

        let (session_vh, obj_vh) = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                let svh = ctx.register_session(BackendHandle(backend_session.0), backend_slot);
                let ovh = ctx.map_test_object(BackendHandle(backend_object.0));
                (svh, ovh)
            })
            .await
            .unwrap();

        // Pre-populate attr_cache for the object (simulates a coalescer cache hit).
        ctx_mgr
            .attr_cache_put(
                &ctx_id,
                obj_vh.0,
                CkAttributeType::ID,
                CachedAttr { value: SecretBytes::new(b"obj-id".to_vec()), ck_rv: CkRv::OK.0 },
            )
            .await;
        assert!(
            ctx_mgr.attr_cache_get(&ctx_id, obj_vh.0, CkAttributeType::ID).await.is_some(),
            "attr_cache must be populated before destroy"
        );

        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let resp = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
                object_handle: obj_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(resp.ck_rv, CkRv::OK.0, "destroy_object must succeed");
        assert!(
            ctx_mgr.attr_cache_get(&ctx_id, obj_vh.0, CkAttributeType::ID).await.is_none(),
            "attr_cache entry for destroyed object must be evicted (I1 fix)"
        );
    }

    /// W1-L13-18: a successful C_DestroyObject revokes the daemon-wide authz
    /// generation (the freed backend handle may be recycled by another
    /// context's create) and evicts the destroyed handle's token entry.
    #[tokio::test]
    async fn destroy_object_revokes_authz_generation() {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();

        let (session_vh, obj_vh) = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                let svh = ctx.register_session(BackendHandle(backend_session.0), backend_slot);
                let ovh = ctx.map_test_object(BackendHandle(backend_object.0));
                (svh, ovh)
            })
            .await
            .unwrap();

        // Seed token-metadata entries for the object and an unrelated handle.
        for vh in [obj_vh.0, 999] {
            ctx_mgr
                .cache_object_metadata(
                    &ctx_id,
                    vh,
                    ObjectMetadata {
                        unique_id: Some(b"tok-uid".to_vec().into()),
                        class: Some(CkObjectClass::SECRET_KEY),
                        is_token: true,
                    },
                    ctx_mgr.begin_metadata_read(),
                )
                .await;
        }
        assert!(
            ctx_mgr.object_metadata(&ctx_id, obj_vh.0).await.is_some(),
            "token entry must be cached before destroy"
        );
        let generation_before = ctx_mgr.authz_generation();

        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let resp = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
                object_handle: obj_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(resp.ck_rv, CkRv::OK.0, "destroy_object must succeed");
        assert_eq!(
            ctx_mgr.authz_generation(),
            generation_before + 1,
            "successful destroy must revoke the authz generation"
        );
        assert!(
            ctx_mgr.object_metadata(&ctx_id, 999).await.is_none(),
            "revocation must invalidate unrelated cached token entries"
        );
    }

    /// Review F-02: a destroyed backend object is gone for EVERYONE —
    /// mappings in other contexts must be evicted too, or a recycled
    /// backend handle aliases a live foreign object (cross-context ABA:
    /// the mint-recorded privacy bit and cached metadata would then
    /// describe the wrong object).
    #[tokio::test]
    async fn destroy_object_evicts_mapping_in_other_contexts() {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        let backend_session_a = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let backend_session_b = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let backend_object = mock.create_object(backend_session_a, Some(&[])).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_a = ctx_mgr.create_context(None).await.unwrap();
        let ctx_b = ctx_mgr.create_context(None).await.unwrap();

        // Both contexts map the same backend object (token object visible
        // to both); B also holds a recorded privacy bit for it.
        let mapped = BackendObject { slot: backend_slot, handle: BackendHandle(backend_object.0) };
        let (session_vh_a, _) = ctx_mgr
            .get_context(&ctx_a, |ctx| {
                let svh = ctx.register_session(BackendHandle(backend_session_a.0), backend_slot);
                let ovh = ctx.map_test_object(BackendHandle(backend_object.0));
                (svh, ovh)
            })
            .await
            .unwrap();
        let obj_vh_b = ctx_mgr
            .get_context(&ctx_b, |ctx| {
                ctx.register_session(BackendHandle(backend_session_b.0), backend_slot);
                let ovh = ctx.map_test_object(BackendHandle(backend_object.0));
                ctx.object_private.insert(ovh, false);
                ovh
            })
            .await
            .unwrap();
        assert!(
            ctx_mgr
                .get_context(&ctx_b, |ctx| { ctx.object_handles.resolve_backend(mapped) })
                .await
                .flatten()
                .is_some(),
            "B must map the object before destroy"
        );

        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let resp = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_a.0.clone(),
                session_handle: session_vh_a.0,
                object_handle: ctx_mgr
                    .get_context(&ctx_a, |c| c.object_handles.resolve_backend(mapped))
                    .await
                    .flatten()
                    .unwrap()
                    .0,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(resp.ck_rv, CkRv::OK.0, "destroy_object must succeed");

        // B's mapping, privacy bit, and metadata must be gone: the backend
        // object no longer exists, so any use must answer handle-invalid
        // instead of aliasing a recycled handle.
        let (mapping, privacy) = ctx_mgr
            .get_context(&ctx_b, |c| {
                (c.object_handles.resolve_backend(mapped), c.object_private.get(&obj_vh_b).copied())
            })
            .await
            .unwrap();
        assert!(mapping.is_none(), "B's stale mapping must be evicted");
        assert!(privacy.is_none(), "B's stale privacy bit must be evicted");
    }

    /// I1 negative: a failed destroy_object must NOT evict the attr_cache entry.
    #[tokio::test]
    async fn failed_destroy_object_keeps_attr_cache_entry() {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();

        // Register session but use a backend object handle that does NOT exist
        // in the mock — mock will return OBJECT_HANDLE_INVALID.
        let (session_vh, obj_vh) = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                let svh = ctx.register_session(BackendHandle(backend_session.0), backend_slot);
                // Object 999 does not exist in the mock.
                let ovh = ctx.map_test_object(BackendHandle(999));
                (svh, ovh)
            })
            .await
            .unwrap();

        ctx_mgr
            .attr_cache_put(
                &ctx_id,
                obj_vh.0,
                CkAttributeType::TOKEN,
                CachedAttr { value: SecretBytes::new(vec![0x01]), ck_rv: CkRv::OK.0 },
            )
            .await;

        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let resp = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
                object_handle: obj_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        // The destroy should fail (non-existent backend object).
        assert_ne!(resp.ck_rv, CkRv::OK.0, "destroying a non-existent object must return an error");
        // Cache must be intact — no successful destroy occurred.
        assert!(
            ctx_mgr.attr_cache_get(&ctx_id, obj_vh.0, CkAttributeType::TOKEN).await.is_some(),
            "attr_cache must be intact after a failed destroy_object"
        );
    }

    /// T5-m1-followup: a session-bound private handle (the post-fix
    /// virtualized OUT-handle state) destroyed from a fresh logged-out
    /// session after the owner session closed reports
    /// `CKR_OBJECT_HANDLE_INVALID` (130) — the backend verdict for the
    /// evicted handle — not the stale mapping's `CKR_USER_NOT_LOGGED_IN`.
    #[tokio::test]
    async fn destroy_object_after_owner_session_close_reports_handle_invalid() {
        use super::register_session_object_handle;

        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();

        let owner_session = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(BackendHandle(backend_session.0), backend_slot)
            })
            .await
            .unwrap();
        // Session-bound + recorded private: the post-fix virtualized OUT
        // state (never logged in).
        let virtual_object = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            owner_session,
            backend_object,
            false,
            Some(true),
            Moment::now(),
        )
        .await;

        // Owner session closes on both layers.
        mock.close_session(backend_session).unwrap();
        ctx_mgr.get_context(&ctx_id, |ctx| ctx.remove_session(owner_session)).await;

        let fresh_backend = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let fresh_session = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(BackendHandle(fresh_backend.0), backend_slot)
            })
            .await
            .unwrap();

        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let resp = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: fresh_session.0,
                object_handle: virtual_object,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(
            resp.ck_rv,
            CkRv::OBJECT_HANDLE_INVALID.0,
            "post-close destroy of an evicted session handle must report 130, not 257"
        );
    }

    /// One mock session/object pair with both
    /// handles registered in a fresh context.
    async fn setup_destroy_fixture() -> (
        Arc<ContextManager>,
        Arc<dyn Pkcs11Backend>,
        crate::server::context_manager::ClientContextId,
        u64,
        u64,
    ) {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let (session_vh, obj_vh) = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                let svh = ctx.register_session(BackendHandle(backend_session.0), backend_slot);
                let ovh = ctx.map_test_object(BackendHandle(backend_object.0));
                (svh, ovh)
            })
            .await
            .unwrap();
        (ctx_mgr, backend, ctx_id, session_vh.0, obj_vh.0)
    }

    /// A destroy whose provider call has freed the object and its handle, but
    /// has not returned yet. The provider hands the same number out again.
    struct ParkedDestroy {
        ctx: HandlerContext,
        owner: ClientContextId,
        session: u64,
        object: u64,
        freed: BackendHandle,
        /// Another client that knows the object: id, session, object handle.
        other: (ClientContextId, u64, u64),
        rpc: tokio::task::JoinHandle<u64>,
        release: std::sync::mpsc::Sender<()>,
    }

    async fn new_client(ctx: &HandlerContext, mock: &MockBackend) -> (ClientContextId, u64) {
        let id = ctx.context_manager.create_context(None).await.unwrap();
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        let session = ctx
            .context_manager
            .get_context(&id, |c| c.register_session(BackendHandle(backend_session.0), slot).0)
            .await
            .unwrap();
        (id, session)
    }

    async fn create(ctx: &HandlerContext, client: &ClientContextId, session: u64) -> u64 {
        let resp = super::create_object(
            ctx,
            Request::new(pkcs11_proxy_ng_proto::CreateObjectRequest {
                client_context_id: client.0.clone(),
                session_handle: session,
                template: Vec::new(),
                template_null: false,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(resp.ck_rv, CkRv::OK.0);
        resp.object_handle
    }

    async fn destroy(
        ctx: &HandlerContext,
        client: &ClientContextId,
        session: u64,
        object: u64,
    ) -> u64 {
        super::destroy_object(
            ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: client.0.clone(),
                session_handle: session,
                object_handle: object,
            }),
        )
        .await
        .unwrap()
        .into_inner()
        .ck_rv
    }

    async fn backend_of(
        ctx: &HandlerContext,
        client: &ClientContextId,
        object: u64,
    ) -> Option<BackendHandle> {
        ctx.context_manager
            .get_context(client, |c| {
                c.mapped_handle(crate::server::handle_map::VirtualHandle(object))
            })
            .await
            .unwrap()
    }

    async fn park_destroy(mock: &Arc<MockBackend>) -> ParkedDestroy {
        park_destroy_after(mock, |_, _, _| {
            let (started, running) = std::sync::mpsc::channel();
            started.send("nothing").unwrap();
            running
        })
        .await
    }

    /// `start` begins another call once the object exists. The destroy follows
    /// when the returned channel says that the call has reached the provider.
    async fn park_destroy_after(
        mock: &Arc<MockBackend>,
        start: impl FnOnce(
            &HandlerContext,
            &ClientContextId,
            u64,
        ) -> std::sync::mpsc::Receiver<&'static str>,
    ) -> ParkedDestroy {
        mock.set_handle_recycling(true);
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        ctx_mgr.register_slot(slot).await;
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let (owner, session) = new_client(&ctx, mock).await;
        let object = create(&ctx, &owner, session).await;
        let freed = backend_of(&ctx, &owner, object).await.unwrap();
        let (other, other_session) = new_client(&ctx, mock).await;
        let other_object =
            ctx.context_manager.get_context(&other, |c| c.map_test_object(freed).0).await;
        let other = (other, other_session, other_object.unwrap());
        let running = start(&ctx, &owner, session);
        tokio::task::spawn_blocking(move || running.recv_timeout(Duration::from_secs(10)).unwrap())
            .await
            .unwrap();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        mock.set_destroy_gate(DestroyPause::AfterEffect, entered_tx, release_rx);
        let rpc = tokio::spawn({
            let (ctx, owner) = (ctx.clone(), owner.clone());
            async move { destroy(&ctx, &owner, session, object).await }
        });
        tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(Duration::from_secs(10)).expect("destroy must reach provider")
        })
        .await
        .unwrap();
        ParkedDestroy { ctx, owner, session, object, freed, other, rpc, release }
    }

    #[tokio::test]
    async fn destroy_leaves_a_new_object_under_the_reused_handle_alone() {
        for same_client in [false, true] {
            let mock = Arc::new(MockBackend::default_test());
            let destroy = park_destroy(&mock).await;
            let ctx = &destroy.ctx;
            let (creator, session) = if same_client {
                (destroy.owner.clone(), destroy.session)
            } else {
                new_client(ctx, &mock).await
            };
            let created = create(ctx, &creator, session).await;
            assert_eq!(backend_of(ctx, &creator, created).await, Some(destroy.freed), "setup");

            destroy.release.send(()).unwrap();
            assert_eq!(destroy.rpc.await.unwrap(), CkRv::OK.0);

            assert_eq!(
                backend_of(ctx, &creator, created).await,
                Some(destroy.freed),
                "the new object must stay usable (same client: {same_client})"
            );
            if same_client {
                assert_ne!(created, destroy.object, "a dead handle must not come back to life");
            }
            assert_eq!(backend_of(ctx, &destroy.owner, destroy.object).await, None);
        }
    }

    /// Two clients destroy the same object. The second must not reach the
    /// provider with a handle that names another object by then.
    #[tokio::test]
    async fn second_destroy_of_an_object_spares_the_one_that_reused_its_handle() {
        let mock = Arc::new(MockBackend::default_test());
        let first = park_destroy(&mock).await;
        let ctx = &first.ctx;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_second, release_rx) = std::sync::mpsc::channel();
        mock.set_destroy_gate(DestroyPause::BeforeEffect, entered_tx, release_rx);
        let second = tokio::spawn({
            let (ctx, client) = (ctx.clone(), first.other.0.clone());
            let (session, object) = (first.other.1, first.other.2);
            async move { destroy(&ctx, &client, session, object).await }
        });
        // Let the second one get as far as it can.
        let _ = tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(Duration::from_millis(300))
        })
        .await
        .unwrap();
        let (creator, session) = new_client(ctx, &mock).await;
        let created = create(ctx, &creator, session).await;
        assert_eq!(backend_of(ctx, &creator, created).await, Some(first.freed), "setup");

        first.release.send(()).unwrap();
        assert_eq!(first.rpc.await.unwrap(), CkRv::OK.0);
        let _ = release_second.send(());
        assert_eq!(second.await.unwrap(), CkRv::OBJECT_HANDLE_INVALID.0);
        assert_eq!(mock.live_object_count(), 1, "the new object must still exist");
        assert_eq!(backend_of(ctx, &creator, created).await, Some(first.freed));
    }

    /// A key generation that was running before the destroy began gets the freed
    /// handle.
    #[tokio::test]
    async fn destroy_leaves_a_key_alone_whose_generation_started_earlier() {
        let mock =
            Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::AES_KEY_GEN]));
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (finish, finish_rx) = std::sync::mpsc::channel();
        let generation: std::sync::Mutex<Option<tokio::task::JoinHandle<_>>> = Default::default();
        let destroy = park_destroy_after(&mock, |ctx, client, session| {
            mock.set_mint_gate(started_tx, finish_rx);
            let mechanism = pkcs11_proxy_ng_proto::Mechanism::try_from(&CkMechanism {
                mechanism_type: CkMechanismType::AES_KEY_GEN,
                params: None,
            })
            .unwrap();
            let request = pkcs11_proxy_ng_proto::GenerateKeyRequest {
                client_context_id: client.0.clone(),
                session_handle: session,
                mechanism: Some(mechanism),
                template: Vec::new(),
                template_null: false,
            };
            let ctx = ctx.clone();
            *generation.lock().unwrap() = Some(tokio::spawn(async move {
                crate::server::grpc_service::key_ops::generate_key(&ctx, Request::new(request))
                    .await
                    .unwrap()
                    .into_inner()
            }));
            started_rx
        })
        .await;
        finish.send(()).unwrap();
        let generation = generation.lock().unwrap().take().unwrap();
        let generated = generation.await.unwrap();
        assert_eq!(generated.ck_rv, CkRv::OK.0);

        destroy.release.send(()).unwrap();
        assert_eq!(destroy.rpc.await.unwrap(), CkRv::OK.0);
        let key = backend_of(&destroy.ctx, &destroy.owner, generated.key_handle).await;
        assert_eq!(key, Some(destroy.freed), "the generated key must stay usable");
    }

    /// The client gave up, but the object is gone all the same.
    #[tokio::test]
    async fn destroy_that_outlives_its_request_still_retires_the_handle() {
        let mock = Arc::new(MockBackend::default_test());
        let destroy = park_destroy(&mock).await;
        destroy.rpc.abort();
        assert!(destroy.rpc.await.unwrap_err().is_cancelled());
        destroy.release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while backend_of(&destroy.ctx, &destroy.owner, destroy.object).await.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the handle of a destroyed object must be retired");
    }

    /// One client with a key in its first session, and a second session.
    async fn client_with_two_sessions(
        ctx: &HandlerContext,
        mock: &MockBackend,
    ) -> (ClientContextId, u64, u64, BackendHandle) {
        let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        ctx.context_manager.register_slot(slot).await;
        let (client, first) = new_client(ctx, mock).await;
        let native = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let second = ctx
            .context_manager
            .get_context(&client, |c| c.register_session(BackendHandle(native.0), slot).0)
            .await
            .unwrap();
        let key = create(ctx, &client, first).await;
        let number = backend_of(ctx, &client, key).await.unwrap();
        (client, first, second, number)
    }

    /// The provider has closed the first session and freed the number of its key,
    /// but the proxy has not finished the close when an object made in the second
    /// session gets that number. Making a key pair can take so long that the first
    /// session's key is younger than the call.
    #[tokio::test]
    async fn closing_a_session_spares_a_new_object_with_the_same_number() {
        for slow in [false, true] {
            let mock = Arc::new(MockBackend::default_test());
            mock.set_handle_recycling(true);
            let backend: Arc<dyn Pkcs11Backend> = mock.clone();
            let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
            let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
            let before = Moment::now();
            let (client, first, second, number) = client_with_two_sessions(&ctx, &mock).await;

            let mut close = ctx_mgr
                .begin_close_session(&client, crate::server::handle_map::VirtualHandle(first))
                .unwrap_or_else(|_| panic!("the session is open"));
            close.mark_started();
            let closed = mock.close_session(CkSessionHandle(close.backend_handle().0));
            let started = if slow { before } else { Moment::now() };
            let any_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
            let native = mock.create_object(any_session, Some(&[])).unwrap();
            assert_eq!(native.0, number.0, "setup: number reused");
            let new = crate::server::grpc_service::service_utils::register_session_object_handle(
                &ctx_mgr,
                &client,
                crate::server::handle_map::VirtualHandle(second),
                native,
                false,
                None,
                started,
            )
            .await;
            close.settle(&closed);

            assert_eq!(backend_of(&ctx, &client, new).await, Some(number), "slow={slow}");
        }
    }

    /// Making a key pair can take so long that another thread creates and destroys an
    /// object meanwhile. The new key can get the freed number before the destroy has
    /// finished in the proxy.
    #[tokio::test]
    async fn a_destroy_spares_the_object_of_a_creation_that_started_earlier() {
        let mock = Arc::new(MockBackend::default_test());
        mock.set_handle_recycling(true);
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let (client, session) = new_client(&ctx, &mock).await;
        let started = Moment::now();
        let old = create(&ctx, &client, session).await;
        let number = backend_of(&ctx, &client, old).await.unwrap();

        let ObjectDestroyStart::Started(destroy) = ctx_mgr.begin_object_destroy(
            &client,
            crate::server::handle_map::VirtualHandle(old),
            number,
        ) else {
            panic!("no other destroy is running");
        };
        let native = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        mock.destroy_object(native, CkObjectHandle(number.0)).unwrap();
        let object = mock.create_object(native, Some(&[])).unwrap();
        assert_eq!(object.0, number.0, "setup: number reused");
        let new = crate::server::grpc_service::service_utils::register_session_object_handle(
            &ctx_mgr,
            &client,
            crate::server::handle_map::VirtualHandle(session),
            object,
            false,
            None,
            started,
        )
        .await;
        destroy.succeeded(|| true);

        assert_eq!(backend_of(&ctx, &client, new).await, Some(number));
        assert_eq!(backend_of(&ctx, &client, old).await, None);
    }

    /// C_Logout destroys a private key of the first session. A key made later in
    /// the second session gets its number, and must survive the first session.
    #[tokio::test]
    async fn an_object_outlives_the_session_that_had_its_number_before() {
        let mock = Arc::new(MockBackend::default_test());
        mock.set_handle_recycling(true);
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let (client, first, second, number) = client_with_two_sessions(&ctx, &mock).await;

        // The mock keeps private session objects at C_Logout, a provider does not.
        let any_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        mock.destroy_object(any_session, CkObjectHandle(number.0)).unwrap();
        let new = create(&ctx, &client, second).await;
        assert_eq!(backend_of(&ctx, &client, new).await, Some(number), "setup: number reused");
        ctx_mgr
            .get_context(&client, |c| {
                c.remove_session(crate::server::handle_map::VirtualHandle(first))
            })
            .await;

        assert_eq!(backend_of(&ctx, &client, new).await, Some(number));
    }

    /// The same while the session of the old object is just being closed: a search in
    /// the other session returns a token object that has the number already.
    #[tokio::test]
    async fn closing_a_session_spares_a_found_token_object_with_the_same_number() {
        let mock = Arc::new(MockBackend::default_test());
        mock.set_handle_recycling(true);
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let (client, first, second, number) = client_with_two_sessions(&ctx, &mock).await;

        let mut close = ctx_mgr
            .begin_close_session(&client, crate::server::handle_map::VirtualHandle(first))
            .unwrap_or_else(|_| panic!("the session is open"));
        close.mark_started();
        let closed = mock.close_session(CkSessionHandle(close.backend_handle().0));
        let search = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let token = CkAttribute {
            attr_type: CkAttributeType::TOKEN,
            value: Some(CkAttributeValue::Bool(true)),
        };
        let native = mock.create_object(search, Some(&[token])).unwrap();
        assert_eq!(native.0, number.0, "setup: number reused");
        let found = crate::server::grpc_service::service_utils::register_object_handles(
            &ctx,
            &client,
            second,
            search,
            &[native],
        )
        .await
        .unwrap()[0];
        close.settle(&closed);

        assert_eq!(backend_of(&ctx, &client, found).await, Some(number));
    }

    /// A search reads the facts of its results first and registers them later. In
    /// between, the session of a found key can close, and its number can go to an
    /// object that the client may not use.
    #[tokio::test]
    async fn a_search_keeps_no_facts_of_an_object_that_is_gone() {
        let mock = Arc::new(MockBackend::default_test());
        mock.set_handle_recycling(true);
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let (client, first, second, number) = client_with_two_sessions(&ctx, &mock).await;
        let native = CkObjectHandle(number.0);
        let search = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let is_now = |class: CkObjectClass, token: bool| {
            let class = MockAttributeSlot::Value(CkAttributeValue::Ulong(class.0));
            mock.set_attribute(native, CkAttributeType::CLASS, class);
            let token = MockAttributeSlot::Value(CkAttributeValue::Bool(token));
            mock.set_attribute(native, CkAttributeType::TOKEN, token);
        };

        is_now(CkObjectClass::SECRET_KEY, false);
        let read = ctx_mgr.begin_metadata_read();
        let facts =
            crate::server::grpc_service::authorization::fetch_object_metadata(&ctx, search, native)
                .await
                .unwrap();
        ctx_mgr
            .get_context(&client, |c| {
                c.remove_session(crate::server::handle_map::VirtualHandle(first))
            })
            .await;
        is_now(CkObjectClass::PRIVATE_KEY, true);
        let found = crate::server::grpc_service::service_utils::register_object_handles(
            &ctx,
            &client,
            second,
            search,
            &[native],
        )
        .await
        .unwrap()[0];
        ctx_mgr.cache_object_metadata(&client, found, facts, read).await;

        assert_eq!(backend_of(&ctx, &client, found).await, Some(number));
        assert!(ctx_mgr.object_metadata(&client, found).await.is_none());
    }

    /// The number of a private session key may also go to a token key that a search
    /// returns. That one lives on when the session of the old key closes, while the
    /// same session key found again does not.
    #[tokio::test]
    async fn a_found_token_object_outlives_the_session_that_had_its_number_before() {
        for token in [true, false] {
            let mock = Arc::new(MockBackend::default_test());
            let backend: Arc<dyn Pkcs11Backend> = mock.clone();
            let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
            let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
            let (client, first, second, number) = client_with_two_sessions(&ctx, &mock).await;
            let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
            ctx_mgr.get_context(&client, |c| c.login_ended(slot)).await;
            // The object that has the number now.
            let native = CkObjectHandle(number.0);
            for (attribute, value) in
                [(CkAttributeType::TOKEN, token), (CkAttributeType::PRIVATE, false)]
            {
                let value = MockAttributeSlot::Value(CkAttributeValue::Bool(value));
                mock.set_attribute(native, attribute, value);
            }
            let search = ctx_mgr
                .get_context(&client, |c| {
                    c.session_handles.resolve(crate::server::handle_map::VirtualHandle(second))
                })
                .await
                .flatten()
                .unwrap();
            mock.find_objects_init(CkSessionHandle(search.0), Some(&[])).unwrap();
            mock.set_find_objects_result(vec![native]);
            let found = super::super::search::find_objects(
                &ctx,
                Request::new(pkcs11_proxy_ng_proto::FindObjectsRequest {
                    client_context_id: client.0.clone(),
                    session_handle: second,
                    max_object_count: 10,
                }),
            )
            .await
            .unwrap()
            .into_inner()
            .object_handles;
            assert_eq!(found.len(), 1, "token={token}");
            assert_eq!(backend_of(&ctx, &client, found[0]).await, Some(number));
            ctx_mgr
                .get_context(&client, |c| {
                    c.remove_session(crate::server::handle_map::VirtualHandle(first))
                })
                .await;
            let expected = token.then_some(number);
            assert_eq!(backend_of(&ctx, &client, found[0]).await, expected, "token={token}");
        }
    }

    #[tokio::test]
    async fn destroy_then_copy_reports_object_handle_invalid() {
        let (ctx_mgr, backend, ctx_id, session_vh, obj_vh) = setup_destroy_fixture().await;
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);

        let destroy = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh,
                object_handle: obj_vh,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(destroy.ck_rv, CkRv::OK.0, "destroy must succeed");

        let copy = super::copy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::CopyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh,
                object_handle: obj_vh,
                template: Vec::new(),
                template_null: true,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(
            copy.ck_rv,
            CkRv::OBJECT_HANDLE_INVALID.0,
            "copy-after-destroy must report OBJECT_HANDLE_INVALID"
        );
        assert_eq!(copy.new_object_handle, 0, "failed copy must not mint a handle");
    }

    #[tokio::test]
    async fn double_destroy_reports_object_handle_invalid() {
        let (ctx_mgr, backend, ctx_id, session_vh, obj_vh) = setup_destroy_fixture().await;
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);

        let first = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh,
                object_handle: obj_vh,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(first.ck_rv, CkRv::OK.0, "first destroy must succeed");

        let second = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh,
                object_handle: obj_vh,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(
            second.ck_rv,
            CkRv::OBJECT_HANDLE_INVALID.0,
            "double destroy must report OBJECT_HANDLE_INVALID"
        );
    }

    #[tokio::test]
    async fn destroyed_and_unknown_handles_are_forwarded_as_zero() {
        use super::super::super::service_utils::{
            resolve_session_and_object, resolve_session_and_two_objects,
        };

        let (ctx_mgr, backend, ctx_id, session_vh, obj_vh) = setup_destroy_fixture().await;
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);

        let destroy = super::destroy_object(
            &ctx,
            Request::new(pkcs11_proxy_ng_proto::DestroyObjectRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh,
                object_handle: obj_vh,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(destroy.ck_rv, CkRv::OK.0, "destroy must succeed");

        let zero = CkObjectHandle(0);
        for handle in [obj_vh, 9999] {
            let (_, object) =
                resolve_session_and_object(&ctx, &ctx_id, session_vh, handle).await.unwrap();
            let (_, first, second) =
                resolve_session_and_two_objects(&ctx, &ctx_id, session_vh, handle, handle)
                    .await
                    .unwrap();
            assert_eq!((object, first, second), (zero, zero, zero), "{handle}");
        }
    }

    #[tokio::test]
    async fn copy_with_unknown_token_metadata_preserves_success_and_session_cleanup() {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        let source = mock.create_object(session, Some(&[])).unwrap();
        let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let id = manager.create_context(None).await.unwrap();
        let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        let (session_vh, source_vh) = manager
            .get_context(&id, |c| {
                let session_vh = c.register_session(BackendHandle(session.0), slot);
                let source_vh = c.map_test_object(BackendHandle(source.0));
                (session_vh, source_vh)
            })
            .await
            .unwrap();
        // This mock stores only the copy template. A storage-class result
        // without TOKEN therefore returns ATTRIBUTE_TYPE_INVALID to the
        // lifetime probe. It models the probe failure, not native inheritance
        // (which is covered by the real SoftHSM integration regression).
        let response = super::copy_object(
            &HandlerContext::for_test(&manager, &backend),
            Request::new(pkcs11_proxy_ng_proto::CopyObjectRequest {
                client_context_id: id.0.clone(),
                session_handle: session_vh.0,
                object_handle: source_vh.0,
                template: vec![pkcs11_proxy_ng_proto::Attribute {
                    attr_type: CkAttributeType::CLASS.0,
                    value: Some(pkcs11_proxy_ng_proto::attribute::Value::UlongValue(
                        CkObjectClass::DATA.0,
                    )),
                }],
                template_null: false,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(
            response.ck_rv,
            CkRv::OK.0,
            "metadata failure must not replace native copy success"
        );
        assert_ne!(
            response.new_object_handle, 0,
            "successful copy must still return its virtual handle"
        );
        let copied = crate::server::handle_map::VirtualHandle(response.new_object_handle);
        assert!(manager.get_context(&id, |c| c.mapped_handle(copied).is_some()).await.unwrap());
        let response = crate::server::grpc_service::session::close_session(
            &HandlerContext::for_test(&manager, &backend),
            Request::new(pkcs11_proxy_ng_proto::CloseSessionRequest {
                client_context_id: id.0.clone(),
                session_handle: session_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(response.ck_rv, CkRv::OK.0);
        assert!(
            manager.get_context(&id, |c| c.mapped_handle(copied).is_none()).await.unwrap(),
            "unknown copied-object lifetime keeps conservative session cleanup"
        );
    }

    #[tokio::test]
    async fn copied_token_metadata_failure_preserves_only_unambiguous_explicit_lifetime() {
        use pkcs11_proxy_ng_proto::attribute::Value;
        for (name, overrides, observed, survives) in [
            ("bool true unreadable", vec![Value::BoolValue(true)], Err(CkRv::DEVICE_ERROR), true),
            (
                "byte true unreadable",
                vec![Value::BytesValue(vec![1])],
                Err(CkRv::DEVICE_ERROR),
                true,
            ),
            (
                "string true unreadable",
                vec![Value::StringValue(String::from("\u{1}"))],
                Err(CkRv::DEVICE_ERROR),
                true,
            ),
            (
                "string false unreadable",
                vec![Value::StringValue(String::from("\0"))],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            (
                "bool false unreadable",
                vec![Value::BoolValue(false)],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            (
                "byte false unreadable",
                vec![Value::BytesValue(vec![0])],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            (
                "duplicate true unreadable",
                vec![Value::BoolValue(true), Value::BoolValue(true)],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            (
                "conflicting unreadable",
                vec![Value::BoolValue(true), Value::BoolValue(false)],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            (
                "empty bytes unreadable",
                vec![Value::BytesValue(vec![])],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            (
                "wide bytes unreadable",
                vec![Value::BytesValue(vec![1, 0])],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            (
                "nonboolean byte unreadable",
                vec![Value::BytesValue(vec![2])],
                Err(CkRv::DEVICE_ERROR),
                false,
            ),
            ("ulong unreadable", vec![Value::UlongValue(1)], Err(CkRv::DEVICE_ERROR), false),
            (
                "observed false wins",
                vec![Value::BoolValue(true)],
                Ok(CkAttributeValue::Bool(false)),
                false,
            ),
            (
                "observed true wins",
                vec![Value::BoolValue(false)],
                Ok(CkAttributeValue::Bool(true)),
                true,
            ),
        ] {
            let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
            let backend: Arc<dyn Pkcs11Backend> = mock.clone();
            let session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
            let other = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
            let source = mock.create_object(session, Some(&[])).unwrap();
            mock.set_attribute_read_override(CkAttributeType::TOKEN, observed);
            let manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
            let id = manager.create_context(None).await.unwrap();
            let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
            let (session_vh, source_vh) = manager
                .get_context(&id, |c| {
                    let session_vh = c.register_session(BackendHandle(session.0), slot);
                    c.register_session(BackendHandle(other.0), slot);
                    let source_vh = c.map_test_object(BackendHandle(source.0));
                    (session_vh, source_vh)
                })
                .await
                .unwrap();
            let response = super::copy_object(
                &HandlerContext::for_test(&manager, &backend),
                Request::new(pkcs11_proxy_ng_proto::CopyObjectRequest {
                    client_context_id: id.0.clone(),
                    session_handle: session_vh.0,
                    object_handle: source_vh.0,
                    template: overrides
                        .into_iter()
                        .map(|value| pkcs11_proxy_ng_proto::Attribute {
                            attr_type: CkAttributeType::TOKEN.0,
                            value: Some(value),
                        })
                        .collect(),
                    template_null: false,
                }),
            )
            .await
            .unwrap()
            .into_inner();
            assert_eq!(
                response.ck_rv,
                CkRv::OK.0,
                "{name}: metadata must not replace native copy success"
            );
            let copied = crate::server::handle_map::VirtualHandle(response.new_object_handle);
            assert_ne!(copied.0, 0, "{name}: native success must return a handle");
            assert!(
                manager.get_context(&id, |c| c.mapped_handle(copied).is_some()).await.unwrap(),
                "{name}: copied handle must resolve before closing its session"
            );
            let response = crate::server::grpc_service::session::close_session(
                &HandlerContext::for_test(&manager, &backend),
                Request::new(pkcs11_proxy_ng_proto::CloseSessionRequest {
                    client_context_id: id.0.clone(),
                    session_handle: session_vh.0,
                }),
            )
            .await
            .unwrap()
            .into_inner();
            assert_eq!(response.ck_rv, CkRv::OK.0);
            assert_eq!(
                manager.get_context(&id, |c| c.mapped_handle(copied).is_some()).await.unwrap(),
                survives,
                "{name}: virtual lifetime after closing creator with another session open"
            );
        }
    }

    /// P2-13 shared fixture: mock + one backend session registered as a
    /// virtual session in a fresh context. Returns (mock, backend,
    /// ctx_mgr, ctx_id, virtual session handle).
    async fn mint_settlement_fixture() -> (
        Arc<MockBackend>,
        Arc<dyn Pkcs11Backend>,
        Arc<ContextManager>,
        crate::server::context_manager::ClientContextId,
        u64,
    ) {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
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

    /// Poll until the mock's live-object count and destroy count reach
    /// the expected settlement state, or fail loudly instead of hanging.
    async fn await_mint_settlement(mock: &Arc<MockBackend>, live: usize, destroys: usize) {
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

    /// P2-13: cancelling CreateObject after native entry must not
    /// orphan the late-minted object: the completion owner destroys it
    /// exactly once and no mapping is ever published.
    #[tokio::test]
    async fn create_object_cancel_after_entry_leaves_no_orphan() {
        let (mock, backend, ctx_mgr, ctx_id, session_vh) = mint_settlement_fixture().await;
        assert_eq!(mock.live_object_count(), 0, "fixture starts empty");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        mock.set_mint_gate(entered_tx, release_rx);

        let rpc = {
            let (ctx_mgr, backend, ctx_id) = (ctx_mgr.clone(), backend.clone(), ctx_id.clone());
            tokio::spawn(async move {
                super::create_object(
                    &HandlerContext::for_test(&ctx_mgr, &backend),
                    Request::new(pkcs11_proxy_ng_proto::CreateObjectRequest {
                        client_context_id: ctx_id.0.clone(),
                        session_handle: session_vh,
                        template: vec![pkcs11_proxy_ng_proto::Attribute {
                            attr_type: CkAttributeType::TOKEN.0,
                            value: Some(pkcs11_proxy_ng_proto::attribute::Value::BoolValue(true)),
                        }],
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
        assert_eq!(op, "create_object");

        rpc.abort();
        assert!(rpc.await.expect_err("aborted join must err").is_cancelled());
        release_tx.send(()).expect("parked worker alive");

        await_mint_settlement(&mock, 0, 1).await;
        let published =
            ctx_mgr.get_context(&ctx_id, |ctx| ctx.created_objects.len()).await.unwrap_or(0);
        assert_eq!(published, 0, "cancelled mint must never publish a mapping");
    }

    /// P2-13: cancelling CopyObject after native entry must not orphan
    /// the late-minted copy (the source object must survive).
    #[tokio::test]
    async fn copy_object_cancel_after_entry_leaves_no_orphan() {
        let (mock, backend, ctx_mgr, ctx_id, session_vh) = mint_settlement_fixture().await;
        // Source object, minted + mapped directly (no handler).
        let backend_session = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.session_handles.resolve(crate::server::handle_map::VirtualHandle(session_vh))
            })
            .await
            .unwrap()
            .unwrap();
        let source = mock
            .create_object(CkSessionHandle(backend_session.0), Some(&[]))
            .expect("source object");
        let source_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| ctx.map_test_object(BackendHandle(source.0)))
            .await
            .unwrap();
        assert_eq!(mock.live_object_count(), 1, "only the source exists");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        mock.set_mint_gate(entered_tx, release_rx);

        let rpc = {
            let (ctx_mgr, backend, ctx_id) = (ctx_mgr.clone(), backend.clone(), ctx_id.clone());
            tokio::spawn(async move {
                super::copy_object(
                    &HandlerContext::for_test(&ctx_mgr, &backend),
                    Request::new(pkcs11_proxy_ng_proto::CopyObjectRequest {
                        client_context_id: ctx_id.0.clone(),
                        session_handle: session_vh,
                        object_handle: source_vh.0,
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
        assert_eq!(op, "copy_object");

        rpc.abort();
        assert!(rpc.await.expect_err("aborted join must err").is_cancelled());
        release_tx.send(()).expect("parked worker alive");

        // The late copy is destroyed exactly once; the source survives.
        await_mint_settlement(&mock, 1, 1).await;
    }
}
