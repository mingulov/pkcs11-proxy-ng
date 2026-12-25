use std::sync::Arc;

use tonic::{Request, Response, Status};
use tracing::{info, warn};

use pkcs11_proxy_ng_backend::Pkcs11Backend;
use pkcs11_proxy_ng_types::*;

use super::super::super::context_manager::{ClientContextId, ContextManager, LoginState};
use super::super::service_utils::{
    acquire_slot_login_lock, resolve_session_slot_login, spawn_backend,
};

pub(crate) fn login_state_for_user_type(user_type: CkUserType) -> Option<LoginState> {
    match user_type {
        CkUserType::So => Some(LoginState::So),
        CkUserType::User => Some(LoginState::User),
        CkUserType::ContextSpecific => None,
    }
}

pub(super) async fn login(
    ctx_mgr: &Arc<ContextManager>,
    backend_ref: &Arc<dyn Pkcs11Backend>,
    request: Request<pkcs11_proxy_ng_proto::LoginRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::LoginResponse>, Status> {
    // W1-C8-11: `LoginRequest` is `ZeroizeOnDrop`; take owned fields out
    // with `mem::take` instead of moving them.
    let mut req = request.into_inner();
    let ctx_id = ClientContextId(std::mem::take(&mut req.client_context_id));

    let user_type = match CkUserType::from_raw(req.user_type) {
        Some(user_type) => user_type,
        None => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse {
                ck_rv: CkRv::USER_TYPE_INVALID.0,
            }));
        }
    };
    let requested_login_state = login_state_for_user_type(user_type);

    // Pre-resolve with transient contexts-DashMap guards (released before
    // locking) to discover the owning slot for lock selection. The handle and
    // login state from this read are NOT used: the authoritative resolve
    // happens under the slot lock below (W1-L6-25).
    let slot = match resolve_session_slot_login(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok((_, slot, _)) => slot,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse { ck_rv: rv.0 }));
        }
    };

    // Serialize login on this slot (M5): hold the per-slot lock across the
    // cross-context login-state scan, the backend C_Login, and the login_state
    // insert. Otherwise two clients racing the first login on the shared token
    // both see "no other login" and both take the real-login path, and the
    // second is answered USER_ALREADY_LOGGED_IN instead of the logical OK.
    // W1-L6-08: `mut` so F-01 reconcile below can release this guard
    // across the logout and re-acquire it for the retry + mint.
    let mut _login_lock = match acquire_slot_login_lock(ctx_mgr, slot).await {
        Ok(guard) => guard,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse { ck_rv: rv.0 }));
        }
    };

    if super::super::service_utils::caller_has_gone() {
        // It has given up while it waited: do not spend an attempt on its PIN.
        return Err(Status::cancelled("the client has given up"));
    }

    // W1-L6-25: authoritative resolve UNDER the slot lock. Close takes the
    // same lock around suspend, so a session closed between the pre-resolve
    // and here now resolves to None — fail cleanly instead of driving the
    // backend with a stale handle.
    //
    // Lock ordering (Task 3 order, shared with login/logout/login_user/
    // close): per-slot login tokio Mutex OUTER; while holding it, take only
    // TRANSIENT contexts-DashMap guards. Never acquire the slot lock while
    // holding a contexts guard.
    let (session, _current_login_state) =
        match resolve_session_slot_login(ctx_mgr, &ctx_id, req.session_handle).await {
            Ok((session, resolved_slot, login_state)) if resolved_slot == slot => {
                (session, login_state)
            }
            Ok(_) => {
                // Slot rebound under a live virtual id: unreachable while vh
                // ids are monotonic, but fail closed — the held lock covers
                // the pre-resolved slot only.
                return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse {
                    ck_rv: CkRv::SESSION_HANDLE_INVALID.0,
                }));
            }
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse { ck_rv: rv.0 }));
            }
        };

    // G2-PR3: per-slot aggregate failed-login budget. Fast-reject during the
    // cooldown window without touching the backend — the proxy stops feeding
    // the backend's shared PIN-lockout counter. Inert (always false) when
    // `per_slot_failed_login_budget` is unset → byte-identical to today.
    // Caller-visible CKR_PIN_LOCKED (W1-L3-01): the proxy refuses to forward
    // further PIN attempts for now — the app must stop trying PINs, the same
    // action a backend lockout demands. Distinct from the GENERAL_ERROR
    // lock-timeout above.
    if crate::server::rate_quota::login_slot_in_cooldown(slot) {
        return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse {
            ck_rv: CkRv::PIN_LOCKED.0,
        }));
    }

    // Hold PIN bytes in `SecretBytes`: the backing buffer is overwritten
    // when dropped, and Debug redacts the secret (audit/log safety net).
    let pin = std::mem::take(&mut req.pin).map(SecretBytes::new);
    // D6(1) contended-login marker needs PIN-presence after `pin` moves
    // into the backend closure below: only a presented PIN (not a
    // protected-path `None`) records a contended attempt.
    let pin_presented = pin.is_some();

    // T20: NO short-circuit past this point — every login attempt, including
    // same-context re-logins and logins while another context holds the
    // slot, is forwarded to the backend and the backend's verdict is
    // returned verbatim. The removed W1-L13-11/W1-L7-15 same-context and
    // D6(3) cross-context short-circuits asserted a physical C_Login
    // "could only answer ALREADY (without even checking the PIN)" — but
    // re-validating backends (BouncyHSM, opencryptoki) answer a wrong PIN
    // with PIN_INCORRECT even while logged in, and check error precedence
    // natively (e.g. SO-on-readonly-session). Asserting ALREADY locally
    // diverged from all of them (15 lanes). Forwarding preserves every
    // rule the short-circuits protected: ALREADY still mints nothing
    // (D6(3) "never a login on an unverified PIN" — the backend, not an
    // assertion, is the verifier now), re-mint on OK is idempotent (set +
    // map insert), and PIN-retry burn matches direct exactly (the call the
    // short-circuit skipped is the call direct always makes).

    let user_type_raw = req.user_type;
    // A second wiping copy for a possible F-01 reconcile retry below; both
    // copies are wiped on drop.
    let pin_retry = pin.clone();
    let backend = backend_ref.clone();
    let result = spawn_backend(move || {
        // Transfer into a wiping owner for the FFI boundary; the moved
        // `SecretBytes` (and this transfer) are wiped on drop.
        let pin = pin.map(SecretBytes::into_zeroizing);
        backend.login(session, user_type, pin.as_deref().map(Vec::as_slice))
    })
    .await?;

    // F-01 reconcile-on-ALREADY: the backend answers ALREADY but — rechecked
    // under the already-held slot lock — NO live context holds this slot, so
    // the backend login is orphaned (a best-effort last-holder logout was
    // skipped or failed). Without this the slot bricks: every future login
    // gets ALREADY with no state minted, and no path ever logs out. Reconcile
    // with one backend logout through this session, then retry the login
    // exactly once so the PIN verifies against a logged-out token.
    // W1-L6-08: the slot lock is released across the logout and
    // re-acquired for the retry (per-attempt acquisition with a
    // generation check) so a slow HSM does not pin other tenants'
    // slot logins for up to 3x request_timeout. The re-acquired guard
    // is stored back into `_login_lock` so the mint path below still
    // runs under the lock (M5 serialization preserved).
    let result = match result {
        Err(rv)
            if (rv == CkRv::USER_ALREADY_LOGGED_IN
                || rv == CkRv::USER_ANOTHER_ALREADY_LOGGED_IN)
                && !ctx_mgr.any_login_state_for_slot(slot) =>
        {
            warn!(
                context_id = %ctx_id.0,
                user_type = user_type_raw,
                "Login reconciling holderless-but-logged-in backend"
            );
            drop(_login_lock);
            let backend = backend_ref.clone();
            let manager = Arc::clone(ctx_mgr);
            let logout = move || manager.provider_logout(&*backend, session, slot);
            if let Err(rv) = spawn_backend(logout).await? {
                warn!(
                    context_id = %ctx_id.0,
                    rv = rv.0,
                    "Login reconcile logout failed; retrying login once anyway"
                );
            }
            // Re-acquire for the retry attempt: another tenant may hold
            // the slot now — refuse rather than queue unboundedly (same
            // GENERAL_ERROR bound as the initial acquisition). Lock
            // order unchanged: slot lock outer, transient
            // contexts-DashMap guards only.
            _login_lock = match acquire_slot_login_lock(ctx_mgr, slot).await {
                Ok(guard) => guard,
                Err(rv) => {
                    return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse { ck_rv: rv.0 }));
                }
            };
            // Generation check: lock-free mapping removers (close-all,
            // eviction) may have dropped or recycled this session while
            // the lock was released. Fail closed — mint nothing for an
            // untracked or rebound handle (same rule as the W1-L6-25
            // post-call verify below).
            match resolve_session_slot_login(ctx_mgr, &ctx_id, req.session_handle).await {
                Ok((fresh_session, fresh_slot, _))
                    if fresh_session == session && fresh_slot == slot => {}
                _ => {
                    return Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse {
                        ck_rv: CkRv::SESSION_HANDLE_INVALID.0,
                    }));
                }
            }
            let backend = backend_ref.clone();
            spawn_backend(move || {
                let pin = pin_retry.map(SecretBytes::into_zeroizing);
                backend.login(session, user_type, pin.as_deref().map(Vec::as_slice))
            })
            .await?
        }
        other => other,
    };

    let ck_rv = match &result {
        Ok(()) => {
            // W1-L6-25 post-call generation verify, still under the slot
            // lock: lock-free mapping removers (close-all, eviction) may have
            // dropped/recycled the mapping mid-call. Mint nothing for a
            // handle we no longer track — the backend login landed, but no
            // LoginState may reference an untracked session.
            match resolve_session_slot_login(ctx_mgr, &ctx_id, req.session_handle).await {
                Ok((fresh_session, fresh_slot, _))
                    if fresh_session == session && fresh_slot == slot =>
                {
                    // G2-PR3: backend accepted the PIN → reset the slot's failure counter
                    // so the budget window starts fresh on the next wrong-PIN attempt.
                    crate::server::rate_quota::record_login_success(slot);
                    if let Some(login_state) = requested_login_state {
                        let inserted = ctx_mgr
                            .get_context(&ctx_id, |ctx| {
                                ctx.login_state.insert(slot, login_state);
                            })
                            .await
                            .is_some();
                        if inserted {
                            // W1-L13-17: sync the holder index with the mint.
                            ctx_mgr.note_login_acquired(&ctx_id, slot);
                        }
                    }
                    info!(context_id = %ctx_id.0, user_type = user_type_raw, "Login succeeded");
                    CkRv::OK.0
                }
                _ => CkRv::SESSION_HANDLE_INVALID.0,
            }
        }
        Err(error) => {
            warn!(context_id = %ctx_id.0, user_type = user_type_raw, rv = error.0, "Login failed");
            // G2-PR3: count PIN-wrong RVs toward the per-slot aggregate budget.
            // PIN_LOCKED is the backend's own lockout — counting it would be
            // redundant. PIN_EXPIRED is not a wrong-PIN attempt. Other RVs
            // (SESSION_HANDLE_INVALID, DEVICE_ERROR, …) are not PIN failures.
            // The trip metric (login_budget_tripped_total) is recorded exactly
            // once per trip inside record_login_failure → record_failure_on.
            if *error == CkRv::PIN_INCORRECT
                || *error == CkRv::PIN_INVALID
                || *error == CkRv::PIN_LEN_RANGE
            {
                crate::server::rate_quota::record_login_failure(slot);
            }
            // D6(1) contended-login marker: the backend reports the slot
            // physically logged in and this context presented a PIN, so a
            // later private mint/use forwards (backend verdict
            // authoritative) instead of refusing 257. Mints NO LoginState
            // (D6(3)) and touches no holder index; the RV stays faithful.
            // Context-specific logins establish no per-slot state (ADR-0002
            // §6), so they record no marker either.
            if (*error == CkRv::USER_ALREADY_LOGGED_IN
                || *error == CkRv::USER_ANOTHER_ALREADY_LOGGED_IN)
                && pin_presented
                && requested_login_state.is_some()
            {
                let _ = ctx_mgr
                    .get_context(&ctx_id, |ctx| {
                        ctx.contended_slot_login.insert(slot);
                    })
                    .await;
            }
            error.0
        }
    };

    Ok(Response::new(pkcs11_proxy_ng_proto::LoginResponse { ck_rv }))
}

pub(super) async fn logout(
    ctx_mgr: &Arc<ContextManager>,
    backend_ref: &Arc<dyn Pkcs11Backend>,
    request: Request<pkcs11_proxy_ng_proto::LogoutRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::LogoutResponse>, Status> {
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    // Pre-resolve with transient contexts-DashMap guards (released before
    // locking) to discover the owning slot for lock selection. The handle and
    // login state from this read are NOT used: the authoritative resolve
    // happens under the slot lock below (W1-L6-25).
    let slot = match resolve_session_slot_login(ctx_mgr, &ctx_id, req.session_handle).await {
        Ok((_, slot, _)) => slot,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::LogoutResponse { ck_rv: rv.0 }));
        }
    };

    // Serialize logout against concurrent login/logout on the same slot (M5),
    // so the cross-context scan and the login_state removal stay atomic.
    // Same cross-tenant DoS bound as login (shared acquisition helper).
    let _login_lock = match acquire_slot_login_lock(ctx_mgr, slot).await {
        Ok(guard) => guard,
        Err(rv) => {
            return Ok(Response::new(pkcs11_proxy_ng_proto::LogoutResponse { ck_rv: rv.0 }));
        }
    };

    // W1-L6-25: authoritative resolve UNDER the slot lock, same as login.
    // Close takes the same lock around suspend, so a session closed between
    // the pre-resolve and here now resolves to None — fail cleanly instead
    // of driving the backend with a stale handle. (No post-call verify: this
    // path only REMOVES login state, never mints it.)
    //
    // Lock ordering (Task 3 order, shared with login/logout/login_user/
    // close): per-slot login tokio Mutex OUTER; while holding it, take only
    // TRANSIENT contexts-DashMap guards. Never acquire the slot lock while
    // holding a contexts guard.
    let (session, current_login_state) =
        match resolve_session_slot_login(ctx_mgr, &ctx_id, req.session_handle).await {
            Ok((session, resolved_slot, login_state)) if resolved_slot == slot => {
                (session, login_state)
            }
            Ok(_) => {
                // Slot rebound under a live virtual id: unreachable while vh
                // ids are monotonic, but fail closed — the held lock covers
                // the pre-resolved slot only.
                return Ok(Response::new(pkcs11_proxy_ng_proto::LogoutResponse {
                    ck_rv: CkRv::SESSION_HANDLE_INVALID.0,
                }));
            }
            Err(rv) => {
                return Ok(Response::new(pkcs11_proxy_ng_proto::LogoutResponse { ck_rv: rv.0 }));
            }
        };

    // W1-L13-17: logout needs the authoritative scan — a missed holder
    // here would take the backend path instead of the logical one.
    let other_login_state =
        ctx_mgr.first_login_state_for_slot_excluding_authoritative(slot, &ctx_id);

    if current_login_state.is_none() && other_login_state.is_some() {
        // Contended-login marker dies with the logout intent, like login
        // state (no backend call on this path — the other holder keeps
        // the physical login).
        let _ = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.contended_slot_login.remove(&slot);
            })
            .await;
        return Ok(Response::new(pkcs11_proxy_ng_proto::LogoutResponse {
            ck_rv: CkRv::USER_NOT_LOGGED_IN.0,
        }));
    }

    if current_login_state.is_some() && other_login_state.is_some() {
        let _ = ctx_mgr.get_context(&ctx_id, |ctx| ctx.login_ended(slot)).await;
        // W1-L13-17: sync the holder index with the release.
        ctx_mgr.note_login_released(&ctx_id, slot);
        // C1: per PKCS#11 §11.6, C_Logout invalidates the application's handles to
        // private objects. The coalescer must not serve cached attributes of those
        // handles after logout. Evicting the entire cache is conservative + correct;
        // over-invalidating public entries is only a performance miss, not a bug.
        ctx_mgr.attr_cache_clear(&ctx_id).await;
        info!(context_id = %ctx_id.0, "Logout completed logically");
        return Ok(Response::new(pkcs11_proxy_ng_proto::LogoutResponse { ck_rv: CkRv::OK.0 }));
    }

    // In the closure, which runs to its end even if the request times out.
    let backend = backend_ref.clone();
    let manager = Arc::clone(ctx_mgr);
    let result = spawn_backend(move || manager.provider_logout(&*backend, session, slot)).await?;

    let ck_rv = match result {
        Ok(()) => {
            let _ = ctx_mgr.get_context(&ctx_id, |ctx| ctx.login_ended(slot)).await;
            // W1-L13-17: sync the holder index with the release.
            ctx_mgr.note_login_released(&ctx_id, slot);
            // C1: per PKCS#11 §11.6, C_Logout invalidates the application's handles to
            // private objects. The coalescer must not serve cached attributes of those
            // handles after logout. Evicting the entire cache is conservative + correct;
            // over-invalidating public entries is only a performance miss, not a bug.
            ctx_mgr.attr_cache_clear(&ctx_id).await;
            info!(context_id = %ctx_id.0, "Logout succeeded");
            CkRv::OK.0
        }
        Err(error) => error.0,
    };

    Ok(Response::new(pkcs11_proxy_ng_proto::LogoutResponse { ck_rv }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tonic::Request;

    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    use pkcs11_proxy_ng_types::*;

    use crate::server::context_manager::{CachedAttr, ClientContextId, ContextManager, LoginState};
    use crate::server::handle_map::BackendHandle;

    // Ensure the coalescer is on for C1 tests. W1-C2-11: holds the
    // resilience serial guard for the whole test so a concurrent config
    // reset cannot flip the flag mid-test; first call wins as before.
    async fn enable_coalesce() -> tokio::sync::MutexGuard<'static, ()> {
        let guard = crate::server::resilience::CONFIG_TEST_GUARD.lock().await;
        crate::server::resilience::configure(None, true);
        guard
    }

    /// C1: a successful C_Logout must clear the calling context's attr_cache so
    /// the coalescer cannot serve cached private-object attributes after the token
    /// has been logged out (post-logout transparency divergence fix).
    #[tokio::test]
    async fn logout_clears_attr_cache_on_success() {
        let _coalesce_guard = enable_coalesce().await;
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        // Open a real backend session and log in so the mock accepts C_Logout.
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        mock.login(backend_session, CkUserType::User, None).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();

        // Register the real backend session in the context and record logged-in state.
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                let vh = ctx.register_session(BackendHandle(backend_session.0), backend_slot);
                ctx.login_state.insert(backend_slot, LoginState::User);
                vh
            })
            .await
            .unwrap();

        // Pre-populate attr_cache to simulate a coalescer entry cached after login.
        ctx_mgr
            .attr_cache_put(
                &ctx_id,
                42,
                CkAttributeType::ID,
                CachedAttr { value: SecretBytes::new(b"cached-id".to_vec()), ck_rv: CkRv::OK.0 },
            )
            .await;
        assert!(
            ctx_mgr.attr_cache_get(&ctx_id, 42, CkAttributeType::ID).await.is_some(),
            "attr_cache must be populated before logout"
        );

        // Call the real logout handler.
        let resp = super::logout(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::LogoutRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(resp.ck_rv, CkRv::OK.0, "logout must succeed");
        assert!(
            ctx_mgr.attr_cache_get(&ctx_id, 42, CkAttributeType::ID).await.is_none(),
            "attr_cache must be empty after C_Logout (C1 fix: post-logout transparency)"
        );
    }

    /// C1 logical path: a logical logout (another context still holds the token)
    /// must also clear the calling context's attr_cache.
    #[tokio::test]
    async fn logical_logout_clears_attr_cache() {
        let _coalesce_guard = enable_coalesce().await;
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        // Open a real backend session and log in.
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();
        mock.login(backend_session, CkUserType::User, None).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));

        // Two contexts on the same slot — ctx_a will attempt logout; ctx_b stays logged in,
        // forcing the logical-logout path (backend NOT called).
        let ctx_a = ctx_mgr.create_context(None).await.unwrap();
        let ctx_b = ctx_mgr.create_context(None).await.unwrap();

        let session_a_vh = ctx_mgr
            .get_context(&ctx_a, |ctx| {
                let vh = ctx.register_session(BackendHandle(backend_session.0), backend_slot);
                ctx.login_state.insert(backend_slot, LoginState::User);
                vh
            })
            .await
            .unwrap();

        // ctx_b is also logged in for the same slot (makes first_login_state_for_slot_excluding
        // return Some, so ctx_a's logout takes the logical path).
        ctx_mgr
            .get_context(&ctx_b, |ctx| {
                ctx.login_state.insert(backend_slot, LoginState::User);
            })
            .await;

        // Pre-populate attr_cache for ctx_a.
        ctx_mgr
            .attr_cache_put(
                &ctx_a,
                7,
                CkAttributeType::LABEL,
                CachedAttr { value: SecretBytes::new(b"my-label".to_vec()), ck_rv: CkRv::OK.0 },
            )
            .await;
        assert!(
            ctx_mgr.attr_cache_get(&ctx_a, 7, CkAttributeType::LABEL).await.is_some(),
            "attr_cache must be populated before logical logout"
        );

        // Logical logout for ctx_a (backend NOT called because ctx_b is still logged in).
        let resp = super::logout(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::LogoutRequest {
                client_context_id: ctx_a.0.clone(),
                session_handle: session_a_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(resp.ck_rv, CkRv::OK.0, "logical logout must succeed");
        assert!(
            ctx_mgr.attr_cache_get(&ctx_a, 7, CkAttributeType::LABEL).await.is_none(),
            "attr_cache must be empty after logical C_Logout (C1 fix)"
        );

        // ctx_b's cache must be untouched.
        ctx_mgr
            .attr_cache_put(
                &ctx_b,
                7,
                CkAttributeType::LABEL,
                CachedAttr { value: SecretBytes::new(b"other".to_vec()), ck_rv: CkRv::OK.0 },
            )
            .await;
        assert!(
            ctx_mgr.attr_cache_get(&ctx_b, 7, CkAttributeType::LABEL).await.is_some(),
            "ctx_b's attr_cache must be unaffected by ctx_a's logout"
        );
    }

    /// C1 negative: a failed logout must NOT clear the attr_cache.
    #[tokio::test]
    async fn failed_logout_does_not_clear_attr_cache() {
        let _coalesce_guard = enable_coalesce().await;
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();

        // Open a session but do NOT login — backend will return USER_NOT_LOGGED_IN.
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();

        // Session not logged in from the ContextManager's perspective either.
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(BackendHandle(backend_session.0), backend_slot)
            })
            .await
            .unwrap();

        // Pre-populate attr_cache.
        ctx_mgr
            .attr_cache_put(
                &ctx_id,
                5,
                CkAttributeType::TOKEN,
                CachedAttr { value: SecretBytes::new(vec![0x01]), ck_rv: CkRv::OK.0 },
            )
            .await;

        // Logout should fail with USER_NOT_LOGGED_IN (context not logged in).
        let resp = super::logout(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::LogoutRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        assert_eq!(
            resp.ck_rv,
            CkRv::USER_NOT_LOGGED_IN.0,
            "logout with no login must return USER_NOT_LOGGED_IN"
        );
        // Cache must be intact — no successful logout occurred.
        assert!(
            ctx_mgr.attr_cache_get(&ctx_id, 5, CkAttributeType::TOKEN).await.is_some(),
            "attr_cache must be intact after a failed logout"
        );
    }

    /// Context-ID invariant: attr_cache_clear by ID is used in the
    /// ContextManager-level test (context_manager/tests.rs); this test
    /// validates that a non-existent ClientContextId is a silent no-op
    /// (matches the contract of all other get_context-based accessors).
    #[tokio::test]
    async fn attr_cache_clear_noop_for_missing_context() {
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let gone = ClientContextId("nonexistent".into());
        ctx_mgr.attr_cache_clear(&gone).await; // must not panic
    }

    /// The login handler's PIN holder must redact secrets in Debug: any
    /// future log line capturing the holder (or its container) must not
    /// leak PIN bytes. Mirrors the holder construction in `login`.
    ///
    /// NOTE: `Vec<u8>` renders in Debug as decimal byte values (`[83,
    /// 117, ...]`), never as a string — so the assertion scans for every
    /// PIN byte's decimal rendering, not the PIN text.
    #[test]
    fn pin_holder_debug_redacts_secret() {
        let pin_bytes = b"SuperSecretPIN!42";
        let pin = Some(SecretBytes::new(pin_bytes.to_vec()));
        let rendered = format!("{pin:?}");
        for byte in pin_bytes {
            assert!(
                !rendered.contains(&byte.to_string()),
                "PIN holder leaks secret byte {byte} via Debug: {rendered}"
            );
        }
    }

    /// W1-L11-07 characterization: login and logout must refuse identically
    /// (W1-L3-01: CKR_GENERAL_ERROR, was CKR_DEVICE_ERROR) when the per-slot
    /// lock is held past the bound. Paused time fast-forwards the
    /// (seconds-long) acquisition timeout.
    #[tokio::test]
    async fn t7_login_and_logout_refuse_general_error_when_slot_lock_held() {
        tokio::time::pause();
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(CkSlotId(0), CkSessionFlags::default()).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let backend_slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(BackendHandle(backend_session.0), backend_slot)
            })
            .await
            .unwrap();

        // Wedge the per-slot login lock; both handlers must time out on it.
        let slot_lock = ctx_mgr.slot_login_lock(backend_slot);
        let _held = slot_lock.lock().await;

        let login_rv = super::login(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::LoginRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
                user_type: CkUserType::User as u64,
                pin: None,
            }),
        )
        .await
        .unwrap()
        .into_inner()
        .ck_rv;
        assert_eq!(login_rv, CkRv::GENERAL_ERROR.0, "login must refuse with GENERAL_ERROR");

        let logout_rv = super::logout(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::LogoutRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
            }),
        )
        .await
        .unwrap()
        .into_inner()
        .ck_rv;
        assert_eq!(logout_rv, CkRv::GENERAL_ERROR.0, "logout must refuse with GENERAL_ERROR");
    }

    /// T20 (replaces W1-L13-11/W1-L7-15 short-circuit): a same-context
    /// re-login is forwarded and the backend's verdict returned verbatim.
    /// The mock is non-revalidating, so it answers ALREADY while logged
    /// in; re-validating backends (BouncyHSM, opencryptoki) answer a wrong
    /// PIN with PIN_INCORRECT on this same path (15 lanes).
    #[tokio::test]
    async fn t20_same_context_relogin_forwards_backend_verdict() {
        let slot = CkSlotId(41);
        let mock = Arc::new(MockBackend::new(vec![slot], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(slot, CkSessionFlags::default()).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(slot)).await;
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(slot),
                )
            })
            .await
            .unwrap();

        let login_req = || pkcs11_proxy_ng_proto::LoginRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle: session_vh.0,
            user_type: CkUserType::User as u64,
            pin: None,
        };
        let first =
            super::login(&ctx_mgr, &backend, Request::new(login_req())).await.unwrap().into_inner();
        assert_eq!(first.ck_rv, CkRv::OK.0, "first login must succeed");
        assert_eq!(mock.login_call_count(), 1);

        let second =
            super::login(&ctx_mgr, &backend, Request::new(login_req())).await.unwrap().into_inner();
        assert_eq!(
            second.ck_rv,
            CkRv::USER_ALREADY_LOGGED_IN.0,
            "re-login must return the backend's ALREADY verbatim"
        );
        assert_eq!(mock.login_call_count(), 2, "re-login must reach the backend");
        // The logical login stays held exactly once (re-mint idempotent).
        let held = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.login_state.get(&crate::server::slot_map::BackendSlotId(slot)).copied()
            })
            .await
            .flatten();
        assert_eq!(held, Some(LoginState::User));
    }

    /// T20: split-brain heal — backend logged out underneath a live holder.
    /// The forwarded re-login re-verifies the PIN (OK here) and the holder
    /// survives; a wrong PIN would surface PIN_INCORRECT instead of the
    /// old asserted ALREADY.
    #[tokio::test]
    async fn t20_relogin_heals_holder_without_backend_login() {
        let slot = CkSlotId(44);
        let mock = Arc::new(MockBackend::new(vec![slot], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(slot, CkSessionFlags::default()).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(slot)).await;
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let backend_slot = crate::server::slot_map::BackendSlotId(slot);
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(BackendHandle(backend_session.0), backend_slot)
            })
            .await
            .unwrap();

        let login_req = || pkcs11_proxy_ng_proto::LoginRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle: session_vh.0,
            user_type: CkUserType::User as u64,
            pin: None,
        };
        let first =
            super::login(&ctx_mgr, &backend, Request::new(login_req())).await.unwrap().into_inner();
        assert_eq!(first.ck_rv, CkRv::OK.0);

        // Reset the BACKEND to logged-out; the logical login stays held.
        mock.logout(backend_session).unwrap();

        let second =
            super::login(&ctx_mgr, &backend, Request::new(login_req())).await.unwrap().into_inner();
        assert_eq!(second.ck_rv, CkRv::OK.0, "re-login must re-verify against the backend");
        assert_eq!(mock.login_call_count(), 2);
        let held = ctx_mgr
            .get_context(&ctx_id, |ctx| ctx.login_state.get(&backend_slot).copied())
            .await
            .flatten();
        assert_eq!(held, Some(LoginState::User), "holder must survive the heal");
    }

    /// T20 (replaces the D6(3) cross-context short-circuit): a second
    /// context's login while another holds the slot is forwarded; the
    /// mock answers ALREADY, which mints nothing (never a login on an
    /// unverified PIN) and is returned verbatim.
    #[tokio::test]
    async fn t20_other_context_login_forwards_without_mint_on_already() {
        let slot = CkSlotId(45);
        let mock = Arc::new(MockBackend::new(vec![slot], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_slot = crate::server::slot_map::BackendSlotId(slot);

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(backend_slot).await;
        let register_session = |ctx_mgr: Arc<ContextManager>,
                                mock: Arc<MockBackend>,
                                ctx_id: ClientContextId| async move {
            let backend_session = mock.open_session(slot, CkSessionFlags::default()).unwrap();
            ctx_mgr
                .get_context(&ctx_id, |ctx| {
                    ctx.register_session(BackendHandle(backend_session.0), backend_slot)
                })
                .await
                .unwrap()
        };
        let ctx_a = ctx_mgr.create_context(None).await.unwrap();
        let session_a = register_session(ctx_mgr.clone(), mock.clone(), ctx_a.clone()).await;
        let ctx_b = ctx_mgr.create_context(None).await.unwrap();
        let session_b = register_session(ctx_mgr.clone(), mock.clone(), ctx_b.clone()).await;

        let login_req =
            |ctx_id: &ClientContextId, session_vh: u64| pkcs11_proxy_ng_proto::LoginRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh,
                user_type: CkUserType::User as u64,
                pin: None,
            };
        let first = super::login(&ctx_mgr, &backend, Request::new(login_req(&ctx_a, session_a.0)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.ck_rv, CkRv::OK.0);

        let second = super::login(&ctx_mgr, &backend, Request::new(login_req(&ctx_b, session_b.0)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.ck_rv, CkRv::USER_ALREADY_LOGGED_IN.0);
        assert_eq!(mock.login_call_count(), 2, "second context must reach the backend");
        let held_b = ctx_mgr
            .get_context(&ctx_b, |ctx| ctx.login_state.get(&backend_slot).copied())
            .await
            .flatten();
        assert_eq!(held_b, None, "ALREADY must mint no logical login");
    }

    /// Setup for the contended-login gate tests: two contexts on one
    /// slot, A logged in (holder), B's login answered ALREADY by the
    /// mock. `pin_b` is B's presented PIN (`None` = protected-path).
    /// Returns the manager, backend, slot, both contexts/sessions, and
    /// B's backend session handle (for use-gate calls).
    async fn contended_login_pair(
        pin_b: Option<Vec<u8>>,
    ) -> (
        Arc<ContextManager>,
        Arc<dyn Pkcs11Backend>,
        crate::server::slot_map::BackendSlotId,
        ClientContextId,
        crate::server::handle_map::VirtualHandle,
        ClientContextId,
        crate::server::handle_map::VirtualHandle,
        CkSessionHandle,
    ) {
        let slot = CkSlotId(46);
        let mock = Arc::new(MockBackend::new(vec![slot], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_slot = crate::server::slot_map::BackendSlotId(slot);

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(backend_slot).await;
        let ctx_a = ctx_mgr.create_context(None).await.unwrap();
        let backend_session_a = mock.open_session(slot, CkSessionFlags::default()).unwrap();
        let session_a = ctx_mgr
            .get_context(&ctx_a, |ctx| {
                ctx.register_session(BackendHandle(backend_session_a.0), backend_slot)
            })
            .await
            .unwrap();
        let ctx_b = ctx_mgr.create_context(None).await.unwrap();
        let backend_session_b = mock.open_session(slot, CkSessionFlags::default()).unwrap();
        let session_b = ctx_mgr
            .get_context(&ctx_b, |ctx| {
                ctx.register_session(BackendHandle(backend_session_b.0), backend_slot)
            })
            .await
            .unwrap();

        let login_req = |ctx_id: &ClientContextId, session_vh: u64, pin: Option<Vec<u8>>| {
            pkcs11_proxy_ng_proto::LoginRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh,
                user_type: CkUserType::User as u64,
                pin,
            }
        };
        let first =
            super::login(&ctx_mgr, &backend, Request::new(login_req(&ctx_a, session_a.0, None)))
                .await
                .unwrap()
                .into_inner();
        assert_eq!(first.ck_rv, CkRv::OK.0);
        let second =
            super::login(&ctx_mgr, &backend, Request::new(login_req(&ctx_b, session_b.0, pin_b)))
                .await
                .unwrap()
                .into_inner();
        assert_eq!(second.ck_rv, CkRv::USER_ALREADY_LOGGED_IN.0);
        let held_b = ctx_mgr
            .get_context(&ctx_b, |ctx| ctx.login_state.get(&backend_slot).copied())
            .await
            .flatten();
        assert_eq!(held_b, None, "ALREADY must mint no logical login");
        (ctx_mgr, backend, backend_slot, ctx_a, session_a, ctx_b, session_b, backend_session_b)
    }

    /// D6(1) contended-login refinement (rc2
    /// `test_rsa_modulus_bits_oversized_value`): a second context that
    /// PRESENTED a PIN and got backend ALREADY must have its subsequent
    /// private mint forwarded — the backend's verdict under its physical
    /// login is authoritative — not refused 257 without consulting it.
    /// D6(3) intact: ALREADY still mints no `LoginState`.
    #[tokio::test]
    async fn contended_pin_login_forwards_private_mint() {
        use crate::server::grpc_service::service_utils::ensure_private_mint_allowed;

        let (ctx_mgr, _, _, _, _, ctx_b, session_b, _) =
            contended_login_pair(Some(vec![1, 2, 3, 4])).await;
        let template = vec![CkAttribute {
            attr_type: CkAttributeType::PRIVATE,
            value: Some(CkAttributeValue::Bool(true)),
        }];
        assert_eq!(
            ensure_private_mint_allowed(&ctx_mgr, &ctx_b, session_b.0, &template).await,
            Ok(()),
            "contended PIN login's private mint must forward"
        );
    }

    /// Same refinement for the USE gate: a contended PIN login's private
    /// object use must forward, not refuse 257.
    #[tokio::test]
    async fn contended_pin_login_forwards_private_use() {
        use crate::server::grpc_service::HandlerContext;
        use crate::server::grpc_service::service_utils::ensure_private_use_allowed;

        let (ctx_mgr, backend, _, _, _, ctx_b, session_b, backend_session_b) =
            contended_login_pair(Some(vec![1, 2, 3, 4])).await;
        // A known-private virtual object (mint-recorded bit: no backend probe).
        let vobj = ctx_mgr
            .get_context(&ctx_b, |ctx| {
                let vh = ctx.map_test_object(BackendHandle(0xBEEF));
                ctx.object_private.insert(vh, true);
                vh
            })
            .await
            .unwrap();
        let hctx = HandlerContext::for_test(&ctx_mgr, &backend);
        assert_eq!(
            ensure_private_use_allowed(
                &hctx,
                &ctx_b,
                session_b.0,
                vobj.0,
                backend_session_b,
                CkObjectHandle(0xBEEF),
            )
            .await,
            Ok(()),
            "contended PIN login's private use must forward"
        );
    }

    /// Logout ends the contended attempt like any login state: after B
    /// logs out, B's private mint is refused again (marker cleared), even
    /// though A still holds the slot login.
    #[tokio::test]
    async fn contended_marker_cleared_on_logout() {
        use crate::server::grpc_service::service_utils::ensure_private_mint_allowed;

        let (ctx_mgr, backend, _, _, _, ctx_b, session_b, _) =
            contended_login_pair(Some(vec![1, 2, 3, 4])).await;
        let template = vec![CkAttribute {
            attr_type: CkAttributeType::PRIVATE,
            value: Some(CkAttributeValue::Bool(true)),
        }];
        assert_eq!(
            ensure_private_mint_allowed(&ctx_mgr, &ctx_b, session_b.0, &template).await,
            Ok(()),
            "precondition: marker forwards before logout"
        );
        let out = super::logout(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::LogoutRequest {
                client_context_id: ctx_b.0.clone(),
                session_handle: session_b.0,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(out.ck_rv, CkRv::USER_NOT_LOGGED_IN.0);
        assert_eq!(
            ensure_private_mint_allowed(&ctx_mgr, &ctx_b, session_b.0, &template).await,
            Err(CkRv::USER_NOT_LOGGED_IN),
            "post-logout mint must refuse (marker cleared)"
        );
    }

    /// Lock-in for the conservative PIN rule: a contended login WITHOUT a
    /// presented PIN sets no marker — its private mint is still refused
    /// (anti-riding for credential-less attempts).
    #[tokio::test]
    async fn contended_pinless_login_still_refuses_private_mint() {
        use crate::server::grpc_service::service_utils::ensure_private_mint_allowed;

        let (ctx_mgr, _, _, _, _, ctx_b, session_b, _) = contended_login_pair(None).await;
        let template = vec![CkAttribute {
            attr_type: CkAttributeType::PRIVATE,
            value: Some(CkAttributeValue::Bool(true)),
        }];
        assert_eq!(
            ensure_private_mint_allowed(&ctx_mgr, &ctx_b, session_b.0, &template).await,
            Err(CkRv::USER_NOT_LOGGED_IN),
            "contended PIN-less login must not pass the mint gate"
        );
    }

    /// Pin: context-specific logins never mint token state, so they must
    /// keep reaching the backend even when this context holds a login.
    #[tokio::test]
    async fn l13_11_context_specific_relogin_still_reaches_backend() {
        let slot = CkSlotId(43);
        let mock = Arc::new(MockBackend::new(vec![slot], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(slot, CkSessionFlags::default()).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(slot)).await;
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(slot),
                )
            })
            .await
            .unwrap();

        let login_as = |user_type: CkUserType| pkcs11_proxy_ng_proto::LoginRequest {
            client_context_id: ctx_id.0.clone(),
            session_handle: session_vh.0,
            user_type: user_type as u64,
            pin: None,
        };
        let first = super::login(&ctx_mgr, &backend, Request::new(login_as(CkUserType::User)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.ck_rv, CkRv::OK.0, "first login must succeed");
        let before = mock.login_call_count();

        let second =
            super::login(&ctx_mgr, &backend, Request::new(login_as(CkUserType::ContextSpecific)))
                .await
                .unwrap()
                .into_inner();
        // The mock token is logged in, so the backend answers ALREADY —
        // the point is the backend WAS reached (no short-circuit).
        assert_eq!(second.ck_rv, CkRv::USER_ALREADY_LOGGED_IN.0);
        assert_eq!(
            mock.login_call_count(),
            before + 1,
            "context-specific login must still reach the backend"
        );
    }

    /// W1-L6-08: F-01 reconcile must release the per-slot login lock
    /// across the logout+retry so a slow HSM does not pin other tenants'
    /// slot logins (pre-fix the lock was held across initial login +
    /// logout + retry, up to 3x request_timeout). The lock must become
    /// acquirable while the delayed reconcile logout is in flight, and
    /// the reconcile must still succeed and mint the logical login.
    #[tokio::test]
    async fn l6_08_reconcile_releases_slot_lock_across_slow_logout() {
        let slot = CkSlotId(44);
        let backend_slot = crate::server::slot_map::BackendSlotId(slot);
        let mock = Arc::new(MockBackend::new(vec![slot], vec![CkMechanismType::RSA_PKCS]));
        let backend: Arc<dyn Pkcs11Backend> = mock.clone();
        let backend_session = mock.open_session(slot, CkSessionFlags::default()).unwrap();

        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        ctx_mgr.register_slot(backend_slot).await;
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let session_vh = ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.register_session(BackendHandle(backend_session.0), backend_slot)
            })
            .await
            .unwrap();

        // Holderless-but-logged-in backend: the token is logged in behind
        // the proxy's back, so the login below enters F-01 reconcile.
        mock.login(backend_session, CkUserType::User, None).unwrap();
        assert!(
            !ctx_mgr.any_login_state_for_slot(backend_slot),
            "setup: no logical holder may exist"
        );
        // Slow-HSM logout: the reconcile logout sleeps this long on the
        // blocking pool, opening the window the lock must be released for.
        mock.set_logout_delay(Duration::from_millis(750));

        let login_fut = super::login(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::LoginRequest {
                client_context_id: ctx_id.0.clone(),
                session_handle: session_vh.0,
                user_type: CkUserType::User as u64,
                pin: None,
            }),
        );
        tokio::pin!(login_fut);
        let slot_lock = ctx_mgr.slot_login_lock(backend_slot);
        let mut released = false;
        let result = loop {
            tokio::select! {
                biased;
                r = &mut login_fut => break r,
                _ = tokio::time::sleep(Duration::from_millis(5)) => {
                    if slot_lock.try_lock().is_ok() {
                        released = true;
                    }
                }
            }
        };
        mock.clear_logout_delay();
        assert!(released, "slot login lock must be released while reconcile logout is in flight");
        let resp = result.unwrap().into_inner();
        assert_eq!(resp.ck_rv, CkRv::OK.0, "reconcile must still succeed");
        let state = ctx_mgr
            .get_context(&ctx_id, |ctx| ctx.login_state.get(&backend_slot).copied())
            .await
            .unwrap();
        assert_eq!(state, Some(LoginState::User), "reconciled login must mint logical state");
    }
}
