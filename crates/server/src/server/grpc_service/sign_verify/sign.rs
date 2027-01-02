// ADR-0013 §5: every `secret_to_plain` use in this file is a prost wire-encoding
// boundary (response/request construction); the standing justification lives in
// `secret_boundary` docs. No plain copy is retained past the enclosing encode.
use pkcs11_proxy_ng_proto::secret_boundary::secret_to_plain;
use std::sync::Arc;
use std::time::Instant;

use pkcs11_proxy_ng_audit::EventClass;
use pkcs11_proxy_ng_types::SecretBytes;
use pkcs11_proxy_ng_types::shape_descriptors::Operation;
use tonic::{Request, Response, Status};

use super::super::authorization::mechanism_permitted;
use super::super::ck_result_to_rv;
use super::super::mechanism_handles::remap_mechanism_handles;
use super::super::mechanism_input::{
    check_client_takes_signature, check_operator_exclusion, check_signature_is_bytes,
    current_registry_snapshot, daemon_validation_abis, sanitize_mechanism_input,
    validate_mechanism_transport,
};
use super::super::service_utils::{
    check_sanitize, ck_rv_only, input_from_wire, parse_mechanism, resolve_session,
    resolve_session_and_key, spawn_backend,
};
use crate::server::context_manager::ClientContextId;
use crate::server::grpc_service::audit_events::emit_auth_event;

use crate::server::grpc_service::HandlerContext;
pub(crate) async fn sign_init(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::SignInitRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::SignInitResponse>, Status> {
    // Q04/F2 test-only entry counter: before every validation gate, so a
    // daemon-side rejection still records the RPC's arrival (the backend
    // provider-entry counter cannot: it sits behind validation).
    if let Some(counter) = &ctx.sign_init_entry_count {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let sanitize_inputs = ctx.sanitize_inputs;
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);
    let otp_abi = req.otp_signature_abi;

    // ADR-0010 sanitize_inputs: reject NULL mechanism before reaching the module.
    if sanitize_inputs && req.mechanism.is_none() {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse {
            ck_rv: pkcs11_proxy_ng_types::CkRv::ARGUMENTS_BAD.0,
        }));
    }

    if req.mechanism.is_none() {
        let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
            Ok(session) => session,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
            }
        };
        let backend = Arc::clone(backend_ref);
        let result = spawn_backend(move || backend.sign_init_cancel(session)).await?;
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse {
            ck_rv: ck_rv_only(result),
        }));
    }

    let (session, key) =
        match resolve_session_and_key(ctx, &ctx_id, req.session_handle, req.key_handle).await {
            Ok(handles) => handles,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
            }
        };

    // S2 §6: single registry snapshot feeds exclusion and transport
    // validation for this request.
    let registry = match current_registry_snapshot(ctx) {
        Ok(registry) => registry,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
        }
    };
    let mechanism = match parse_mechanism(req.mechanism) {
        Ok(mechanism) => mechanism,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
        }
    };
    // S2 §6: operator exclusion precedes authorization.
    if let Err(rv) = check_operator_exclusion(&registry, mechanism.mechanism_type)
        .and_then(|()| check_client_takes_signature(&registry, &mechanism, otp_abi))
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
    }

    // Mechanism policy gate (G3-PR3 Task 3).
    // W1-C1-13: the gate runs before remap on every init handler so identical
    // dual-defect requests yield the same RV regardless of op.
    if !mechanism_permitted(ctx, &ctx_id, req.session_handle, mechanism.mechanism_type).await {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse {
            ck_rv: pkcs11_proxy_ng_types::CkRv::MECHANISM_INVALID.0,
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
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
        }
    };
    // B1: remap object handles embedded in the mechanism parameters;
    // gate each through per-object authz when active (C1).
    let validated =
        match remap_mechanism_handles(ctx, &ctx_id, req.session_handle, session.0, validated).await
        {
            Ok(validated) => validated,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
            }
        };

    let backend = Arc::clone(backend_ref);
    // R20 (S2 §6): optional sanitizer between remap and backend call.
    let validated = match sanitize_mechanism_input(ctx.sanitize_inputs, validated) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: rv.0 }));
        }
    };
    let result = spawn_backend(move || backend.sign_init(session, &validated, key)).await?;
    Ok(Response::new(pkcs11_proxy_ng_proto::SignInitResponse { ck_rv: ck_rv_only(result) }))
}

// NOTE: legacy per-op RPC (W1-L11-21 retention; see service.proto) — not used by the shim; NULL-input class not forwarded (ADR-0010 Scope 2 covers the *_exact paths).
pub(crate) async fn sign(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::SignRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::SignResponse>, Status> {
    let started = Instant::now();
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let sanitize_inputs = ctx.sanitize_inputs;
    // T12: `SignRequest` is `ZeroizeOnDrop`; take owned fields out with
    // `mem::take` instead of moving them.
    let mut req = request.into_inner();
    let ctx_id = ClientContextId(std::mem::take(&mut req.client_context_id));

    let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok(session) => session,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignResponse {
                ck_rv: rv.0,
                signature: Vec::new(),
            }));
        }
    };

    let data = SecretBytes::new(std::mem::take(&mut req.data));
    let data_null_len = req.data_null_len;
    // ADR-0010 sanitize_inputs: validate NULL data pointer before backend call.
    if let Err(rv) = check_sanitize(sanitize_inputs, data_null_len) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignResponse {
            ck_rv: rv.0,
            signature: Vec::new(),
        }));
    }
    let backend = Arc::clone(backend_ref);
    let result = spawn_backend(move || {
        data.expose(|raw| backend.sign(session, input_from_wire(raw, data_null_len)))
    })
    .await?;
    let (ck_rv, signature) = ck_result_to_rv(result);
    // Opt-in data-plane audit: emit fail-open; never reject the op on a dropped record.
    if ctx.audit.as_ref().is_some_and(|a| a.data_plane_enabled()) {
        let _ = emit_auth_event(
            ctx,
            &ctx_id,
            "C_Sign",
            EventClass::DataPlane,
            None,
            Some(req.session_handle),
            ck_rv,
            started,
        );
    }
    Ok(Response::new(pkcs11_proxy_ng_proto::SignResponse {
        ck_rv,
        signature: secret_to_plain(&signature.unwrap_or_default()),
    }))
}

pub(crate) async fn sign_update(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::SignUpdateRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::SignUpdateResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let sanitize_inputs = ctx.sanitize_inputs;
    // T12: `SignUpdateRequest` is `ZeroizeOnDrop`; take owned fields out with
    // `mem::take` instead of moving them.
    let mut req = request.into_inner();
    let ctx_id = ClientContextId(std::mem::take(&mut req.client_context_id));

    let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok(session) => session,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignUpdateResponse { ck_rv: rv.0 }));
        }
    };

    let part = SecretBytes::new(std::mem::take(&mut req.part));
    let part_null_len = req.part_null_len;
    // ADR-0010 sanitize_inputs: validate NULL data pointer before backend call.
    if let Err(rv) = check_sanitize(sanitize_inputs, part_null_len) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignUpdateResponse { ck_rv: rv.0 }));
    }
    let backend = Arc::clone(backend_ref);
    let result = spawn_backend(move || {
        part.expose(|raw| backend.sign_update(session, input_from_wire(raw, part_null_len)))
    })
    .await?;
    Ok(Response::new(pkcs11_proxy_ng_proto::SignUpdateResponse { ck_rv: ck_rv_only(result) }))
}

// NOTE: legacy per-op RPC (W1-L11-21 retention; see service.proto) — not used by the shim; NULL-input class not forwarded (ADR-0010 Scope 2 covers the *_exact paths).
pub(crate) async fn sign_final(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::SignFinalRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::SignFinalResponse>, Status> {
    let started = Instant::now();
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok(session) => session,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignFinalResponse {
                ck_rv: rv.0,
                signature: Vec::new(),
            }));
        }
    };

    let backend = Arc::clone(backend_ref);
    let result = spawn_backend(move || backend.sign_final(session)).await?;
    let (ck_rv, signature) = ck_result_to_rv(result);
    // Opt-in data-plane audit: emit fail-open; never reject the op on a dropped record.
    if ctx.audit.as_ref().is_some_and(|a| a.data_plane_enabled()) {
        let _ = emit_auth_event(
            ctx,
            &ctx_id,
            "C_Sign",
            EventClass::DataPlane,
            None,
            Some(req.session_handle),
            ck_rv,
            started,
        );
    }
    Ok(Response::new(pkcs11_proxy_ng_proto::SignFinalResponse {
        ck_rv,
        signature: secret_to_plain(&signature.unwrap_or_default()),
    }))
}

pub(crate) async fn sign_recover_init(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::SignRecoverInitRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::SignRecoverInitResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let sanitize_inputs = ctx.sanitize_inputs;
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    // ADR-0010 sanitize_inputs: reject NULL mechanism before reaching the module.
    if sanitize_inputs && req.mechanism.is_none() {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
            ck_rv: pkcs11_proxy_ng_types::CkRv::ARGUMENTS_BAD.0,
        }));
    }

    if req.mechanism.is_none() {
        let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
            Ok(session) => session,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
                    ck_rv: rv.0,
                }));
            }
        };
        let backend = Arc::clone(backend_ref);
        let result = spawn_backend(move || backend.sign_recover_init_cancel(session)).await?;
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
            ck_rv: ck_rv_only(result),
        }));
    }

    let (session, key) =
        match resolve_session_and_key(ctx, &ctx_id, req.session_handle, req.key_handle).await {
            Ok(handles) => handles,
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
                    ck_rv: rv.0,
                }));
            }
        };

    // S2 §6: single registry snapshot feeds exclusion and transport
    // validation for this request.
    let registry = match current_registry_snapshot(ctx) {
        Ok(registry) => registry,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
                ck_rv: rv.0,
            }));
        }
    };
    let mechanism = match parse_mechanism(req.mechanism) {
        Ok(mechanism) => mechanism,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
                ck_rv: rv.0,
            }));
        }
    };
    // S2 §6: operator exclusion precedes authorization.
    if let Err(rv) = check_operator_exclusion(&registry, mechanism.mechanism_type)
        .and_then(|()| check_signature_is_bytes(&registry, &mechanism))
    {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse { ck_rv: rv.0 }));
    }

    // Mechanism policy gate (G3-PR3 Task 3).
    // W1-C1-13: the gate runs before remap on every init handler so identical
    // dual-defect requests yield the same RV regardless of op.
    if !mechanism_permitted(ctx, &ctx_id, req.session_handle, mechanism.mechanism_type).await {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
            ck_rv: pkcs11_proxy_ng_types::CkRv::MECHANISM_INVALID.0,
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
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
                ck_rv: rv.0,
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
                return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
                    ck_rv: rv.0,
                }));
            }
        };

    let backend = Arc::clone(backend_ref);
    // R20 (S2 §6): optional sanitizer between remap and backend call.
    let validated = match sanitize_mechanism_input(ctx.sanitize_inputs, validated) {
        Ok(validated) => validated,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse {
                ck_rv: rv.0,
            }));
        }
    };
    let result = spawn_backend(move || backend.sign_recover_init(session, &validated, key)).await?;
    Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverInitResponse { ck_rv: ck_rv_only(result) }))
}

// NOTE: legacy per-op RPC (W1-L11-21 retention; see service.proto) — not used by the shim; NULL-input class not forwarded (ADR-0010 Scope 2 covers the *_exact paths).
pub(crate) async fn sign_recover(
    ctx: &HandlerContext,
    request: Request<pkcs11_proxy_ng_proto::SignRecoverRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::SignRecoverResponse>, Status> {
    let ctx_mgr = &ctx.context_manager;
    let backend_ref = &ctx.backend;
    let sanitize_inputs = ctx.sanitize_inputs;
    // T12: `SignRecoverRequest` is `ZeroizeOnDrop`; take owned fields out
    // with `mem::take` instead of moving them.
    let mut req = request.into_inner();
    let ctx_id = ClientContextId(std::mem::take(&mut req.client_context_id));

    let session = match resolve_session(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok(session) => session,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverResponse {
                ck_rv: rv.0,
                signature: Vec::new(),
            }));
        }
    };

    let data = SecretBytes::new(std::mem::take(&mut req.data));
    let data_null_len = req.data_null_len;
    // ADR-0010 sanitize_inputs: validate NULL data pointer before backend call.
    if let Err(rv) = check_sanitize(sanitize_inputs, data_null_len) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverResponse {
            ck_rv: rv.0,
            signature: Vec::new(),
        }));
    }
    let backend = Arc::clone(backend_ref);
    let result = spawn_backend(move || {
        data.expose(|raw| backend.sign_recover(session, input_from_wire(raw, data_null_len)))
    })
    .await?;
    let (ck_rv, signature) = ck_result_to_rv(result);
    Ok(Response::new(pkcs11_proxy_ng_proto::SignRecoverResponse {
        ck_rv,
        signature: secret_to_plain(&signature.unwrap_or_default()),
    }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    use pkcs11_proxy_ng_types::*;
    use tonic::Request;

    use crate::config::AuditConfig;
    use crate::config::{
        AuthConfig, ExtractPolicyConfig, GrantSpec, PolicyEntry, RichGrantConfig, TokenAccessSpec,
    };
    use crate::server::audit::{AuditSink, spawn_audit_sink};
    use crate::server::auth::policy::TokenPolicy;
    use crate::server::context_manager::{ClientContextId, ContextManager};
    use crate::server::grpc_service::HandlerContext;
    use crate::server::handle_map::BackendHandle;

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("sign-dp-{}-{}", std::process::id(), tag))
    }

    async fn make_ctx() -> (HandlerContext, ClientContextId, u64) {
        make_ctx_with(vec![CkMechanismType::RSA_PKCS]).await
    }

    async fn make_ctx_with(
        mechanisms: Vec<CkMechanismType>,
    ) -> (HandlerContext, ClientContextId, u64) {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], mechanisms));
        let backend: Arc<dyn Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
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
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        (ctx, ctx_id, session_vh.0)
    }

    fn sign_req(
        ctx_id: &ClientContextId,
        session_handle: u64,
    ) -> pkcs11_proxy_ng_proto::SignRequest {
        pkcs11_proxy_ng_proto::SignRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle,
            data: vec![0u8; 4],
            data_null_len: None,
        }
    }

    fn make_sink(dir: &std::path::Path, data_plane: bool) -> AuditSink {
        let cfg = AuditConfig { dir: Some(dir.to_path_buf()), data_plane, ..Default::default() };
        spawn_audit_sink(&cfg).unwrap().expect("sink")
    }

    fn parse_records(dir: &std::path::Path) -> Vec<pkcs11_proxy_ng_audit::AuditRecord> {
        let content = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap_or_default();
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| pkcs11_proxy_ng_audit::record::from_jsonl(l).expect("parse"))
            .collect()
    }

    fn make_audit_dir(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    /// With `data_plane=true`, a C_Sign completion writes a DataPlane record
    /// with method="C_Sign" and the op's real ck_rv into the audit log.
    #[tokio::test]
    async fn data_plane_true_produces_data_plane_record() {
        let dir = temp_dir("on");
        make_audit_dir(&dir);
        let sink = make_sink(&dir, true);
        let (mut ctx, ctx_id, session_vh) = make_ctx().await;
        ctx.audit = Some(sink.clone());

        let resp = super::sign(&ctx, Request::new(sign_req(&ctx_id, session_vh))).await.unwrap();
        // Any ck_rv is fine (sign_init not called → backend returns error rv);
        // fail-open means the response is always returned.
        let ck_rv = resp.into_inner().ck_rv;

        sink.flush().await.unwrap();

        let records = parse_records(&dir);
        let dp = records.iter().find(|r| r.class == pkcs11_proxy_ng_audit::EventClass::DataPlane);
        assert!(dp.is_some(), "DataPlane record must be written when data_plane=true");
        let dp = dp.unwrap();
        assert_eq!(dp.method, "C_Sign");
        assert_eq!(dp.ck_rv, ck_rv, "record must carry the real ck_rv");

        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
        assert!(report.chain_ok, "chain must verify: {report:?}");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// With `data_plane=false`, a C_Sign must NOT write any DataPlane records —
    /// only auth/key-mgmt classes may appear (and none do for a plain sign call).
    #[tokio::test]
    async fn data_plane_false_no_data_plane_record() {
        let dir = temp_dir("off");
        make_audit_dir(&dir);
        let sink = make_sink(&dir, false);
        let (mut ctx, ctx_id, session_vh) = make_ctx().await;
        ctx.audit = Some(sink.clone());

        let _ = super::sign(&ctx, Request::new(sign_req(&ctx_id, session_vh))).await.unwrap();

        sink.flush().await.unwrap();

        let records = parse_records(&dir);
        let has_dp =
            records.iter().any(|r| r.class == pkcs11_proxy_ng_audit::EventClass::DataPlane);
        assert!(!has_dp, "no DataPlane records must appear when data_plane=false");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Fail-open: a saturated sink must NOT cause sign to return a Status error
    /// or change the response — the real ck_rv is always returned.
    #[tokio::test]
    async fn sign_fail_open_saturated_sink() {
        // Build a sink whose channel is already full so every DataPlane emit drops.
        let sink = AuditSink::new_saturated_for_test();
        let (mut ctx, ctx_id, session_vh) = make_ctx().await;
        ctx.audit = Some(sink);

        // sign must return Ok (not a tonic Status error) even with a full channel.
        let resp = super::sign(&ctx, Request::new(sign_req(&ctx_id, session_vh)))
            .await
            .expect("sign must not return a Status error with a saturated audit sink");

        // The ck_rv is whatever the backend returned — never overridden by a drop.
        let _ = resp.into_inner().ck_rv;
    }

    const PEER_IDENTITY: &str = "uid=1000";

    fn mechanism_grant_policy(allowed_mechs: Vec<String>) -> TokenPolicy {
        TokenPolicy::from_config(&AuthConfig {
            allow_all_authenticated: false,
            anonymous_principal: None,
            policy: vec![PolicyEntry {
                identity: PEER_IDENTITY.into(),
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

    async fn setup_with_policy(policy: TokenPolicy) -> (HandlerContext, ClientContextId, u64) {
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let ctx_id = ctx_mgr.create_context(Some(PEER_IDENTITY.into())).await.unwrap();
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

    /// The signature of a one-time password mechanism is a structure with pointers.
    /// A client gets it only if it can take offsets for them (issue #87).
    #[tokio::test]
    async fn one_time_passwords_need_a_client_that_takes_offsets() {
        let native = pkcs11_proxy_ng_types::shape_descriptors::ParamAbi::native().unwrap() as u32;
        let otp = [CkMechanismType::SECURID, CkMechanismType::HOTP, CkMechanismType::ACTI];
        let offered = [&otp[..], &[CkMechanismType::RSA_PKCS]].concat();
        let (ctx, ctx_id, session) = make_ctx_with(offered).await;
        // The provider is asked: the mock has no open session.
        let provider_answer = CkRv::SESSION_HANDLE_INVALID;
        let init = async |mechanism: CkMechanismType, otp_signature_abi: u32| {
            let mechanism = CkMechanism { mechanism_type: mechanism, params: None };
            let req = pkcs11_proxy_ng_proto::SignInitRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session,
                mechanism: Some((&mechanism).try_into().unwrap()),
                key_handle: 0,
                otp_signature_abi,
            };
            CkRv(super::sign_init(&ctx, Request::new(req)).await.unwrap().into_inner().ck_rv)
        };
        for mechanism in otp {
            // An older client sends 0. A client with other structures cannot
            // use the daemon's.
            for abi in (0..=5).filter(|abi| *abi != native) {
                assert_eq!(init(mechanism, abi).await, CkRv::MECHANISM_INVALID, "{mechanism:?}");
            }
            assert_eq!(init(mechanism, native).await, provider_answer, "{mechanism:?}");
        }
        for abi in [0, native] {
            assert_eq!(init(CkMechanismType::RSA_PKCS, abi).await, provider_answer);
        }

        // The standard defines only C_SignInit for them, but a provider may do more.
        let hotp = CkMechanism { mechanism_type: CkMechanismType::HOTP, params: None };
        let req = pkcs11_proxy_ng_proto::SignRecoverInitRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle: session,
            mechanism: Some((&hotp).try_into().unwrap()),
            key_handle: 0,
        };
        let recover = super::sign_recover_init(&ctx, Request::new(req)).await.unwrap();
        assert_eq!(CkRv(recover.into_inner().ck_rv), CkRv::MECHANISM_INVALID);
        let req = pkcs11_proxy_ng_proto::MessageSignInitRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle: session,
            mechanism: Some((&hotp).try_into().unwrap()),
            key_handle: 0,
        };
        let message =
            crate::server::grpc_service::message_crypto::message_sign_init(&ctx, Request::new(req));
        assert_eq!(CkRv(message.await.unwrap().into_inner().ck_rv), CkRv::MECHANISM_INVALID);
    }

    /// Vendor mechanisms with such a result are found by their parameters. If the
    /// configuration says so but none came, the backend could not find it.
    #[test]
    fn a_mechanism_configured_with_one_time_password_parameters_needs_them() {
        let registry = pkcs11_proxy_ng_types::mechanism_registry::MechanismRegistry::from_parts(
            [(0x8000_0001, "otp".to_string()), (0x8000_0002, "raw".to_string())].into(),
            Default::default(),
            Default::default(),
            pkcs11_proxy_ng_types::mechanism_registry::DiscoveryMode::Transparent,
            String::new(),
        );
        let native = pkcs11_proxy_ng_types::shape_descriptors::ParamAbi::native().unwrap() as u32;
        let params = CkMechanismParams::Otp(pkcs11_proxy_ng_types::OtpParams {
            params_presence: pkcs11_proxy_ng_types::PointerArray::present(vec![]),
        });
        let check = |mechanism, params: Option<&CkMechanismParams>, abi| {
            let mechanism =
                CkMechanism { mechanism_type: CkMechanismType(mechanism), params: params.cloned() };
            super::check_client_takes_signature(&registry, &mechanism, abi)
        };
        assert_eq!(check(0x8000_0001, Some(&params), native), Ok(()));
        assert_eq!(check(0x8000_0001, Some(&params), 0), Err(CkRv::MECHANISM_INVALID));
        assert_eq!(check(0x8000_0001, None, native), Err(CkRv::MECHANISM_INVALID));
        assert_eq!(check(0x8000_0002, None, 0), Ok(()));
    }

    /// W1-C1-13 (cross-op pin): same dual defect as the encrypt_init pin —
    /// denied mechanism + unresolvable embedded handle — must answer
    /// CKR_MECHANISM_INVALID on sign_init too.
    #[tokio::test]
    async fn c1_13_dual_defect_returns_mechanism_invalid_on_sign_init() {
        let (ctx, ctx_id, session) =
            setup_with_policy(mechanism_grant_policy(vec!["CKM_RSA_PKCS".into()])).await;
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
        let req = pkcs11_proxy_ng_proto::SignInitRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle: session,
            mechanism: Some(
                pkcs11_proxy_ng_proto::Mechanism::try_from(&ck).expect("HKDF must convert"),
            ),
            key_handle: 0,
            otp_signature_abi: 0,
        };
        let resp = super::sign_init(&ctx, Request::new(req)).await.unwrap().into_inner();
        assert_eq!(
            resp.ck_rv,
            CkRv::MECHANISM_INVALID.0,
            "denied mechanism must win over the bad embedded handle (permitted-before-remap)"
        );
    }
}
