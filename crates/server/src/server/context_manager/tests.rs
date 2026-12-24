use super::*;
use crate::server::handle_map::BackendHandle;
use pkcs11_proxy_ng_types::SecretBytes;

#[tokio::test]
async fn backend_slot_metadata_invalidation_does_not_touch_colliding_virtual_number() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let a = BackendSlotId(CkSlotId(42));
    let b = BackendSlotId(CkSlotId(1));
    mgr.register_slot(a).await;
    mgr.register_slot(b).await;
    assert_eq!(mgr.to_virtual_slot(a).await, Some(VirtualSlotId(1)));
    mgr.cache_token_info(a, "Token42".into(), "serial42".into());
    mgr.cache_token_info(b, "Token1".into(), "serial1".into());
    mgr.invalidate_token_info(a);
    assert_eq!(mgr.cached_token_info(a), None);
    assert_eq!(mgr.cached_token_info(b), Some(("Token1".into(), "serial1".into())));
}

#[test]
fn backend_slot_login_locks_share_only_the_same_backend_slot() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let a = mgr.slot_login_lock(BackendSlotId(CkSlotId(42)));
    let same = mgr.slot_login_lock(BackendSlotId(CkSlotId(42)));
    let other = mgr.slot_login_lock(BackendSlotId(CkSlotId(1)));
    assert!(Arc::ptr_eq(&a, &same));
    assert!(!Arc::ptr_eq(&a, &other));
}

#[test]
fn remove_sessions_for_backend_slot_preserves_other_slot_state() {
    let mut ctx = LogicalClientInstance::new(None);
    let a = BackendSlotId(CkSlotId(42));
    let b = BackendSlotId(CkSlotId(1));
    let sa = ctx.register_session(BackendHandle(101), a);
    let sb = ctx.register_session(BackendHandle(202), b);
    ctx.login_state.insert(a, LoginState::User);
    ctx.login_state.insert(b, LoginState::So);
    assert_eq!(ctx.remove_sessions_for_slot(a), vec![BackendHandle(101)]);
    assert_eq!(ctx.session_handles.resolve(sa), None);
    assert_eq!(ctx.session_handles.resolve(sb), Some(BackendHandle(202)));
    assert_eq!(ctx.session_slots.get(&sb), Some(&b));
    assert!(!ctx.login_state.contains_key(&a));
    assert_eq!(ctx.login_state.get(&b), Some(&LoginState::So));
}

#[test]
fn contended_marker_clears_with_session_and_teardown_lifecycle() {
    // The contended-login marker mirrors login_state eviction: last
    // session out for the slot clears it, bulk slot removal clears it,
    // and teardown clears it.
    let mut ctx = LogicalClientInstance::new(None);
    let a = BackendSlotId(CkSlotId(42));
    let b = BackendSlotId(CkSlotId(1));
    let sa = ctx.register_session(BackendHandle(101), a);
    let sb = ctx.register_session(BackendHandle(202), b);
    ctx.contended_slot_login.insert(a);
    ctx.contended_slot_login.insert(b);
    ctx.remove_session(sa);
    assert!(!ctx.contended_slot_login.contains(&a));
    assert!(ctx.contended_slot_login.contains(&b));
    ctx.remove_sessions_for_slot(b);
    assert!(!ctx.contended_slot_login.contains(&b));
    assert_eq!(ctx.session_handles.resolve(sb), None);

    ctx.contended_slot_login.insert(a);
    ctx.teardown();
    assert!(ctx.contended_slot_login.is_empty());
}

#[tokio::test]
async fn begin_operation_capped_enforces_the_per_context_limit() {
    // M2: a context can hold at most `max_in_flight` concurrent operations; the
    // next is rejected (Err) so one client cannot drain the shared budget. A
    // freed slot allows a new op, and a missing context yields Ok(None).
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let ctx = mgr.create_context(None).await.unwrap();
    let cap = 3;
    let mut guards = Vec::new();
    for _ in 0..cap {
        guards.push(
            mgr.begin_operation_capped(&ctx, cap).expect("under cap").expect("context exists"),
        );
    }
    assert!(mgr.begin_operation_capped(&ctx, cap).is_err(), "must reject at the per-context cap");

    guards.pop(); // free one in-flight slot
    assert!(mgr.begin_operation_capped(&ctx, cap).is_ok(), "a freed slot must allow a new op");

    let gone = ClientContextId("nonexistent".into());
    assert!(
        matches!(mgr.begin_operation_capped(&gone, cap), Ok(None)),
        "a missing context yields Ok(None), not a cap rejection"
    );
}

#[tokio::test]
async fn operation_guard_identity_includes_its_manager() {
    let owner = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let other = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let context_id = owner.create_context(None).await.unwrap();
    let guard = owner.begin_operation(&context_id).expect("context exists");

    assert!(guard.belongs_to(&owner, &context_id));
    assert!(
        !guard.belongs_to(&other, &context_id),
        "the same context-id text in another manager must not reuse this guard",
    );
}

#[test]
fn token_info_cache_serves_within_ttl_and_expires_after() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    mgr.cache_token_info(
        crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        "MockToken".into(),
        "SN1".into(),
    );
    assert_eq!(
        mgr.cached_token_info_within(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            std::time::Duration::from_secs(60)
        ),
        Some(("MockToken".to_string(), "SN1".to_string())),
        "a fresh entry must be served"
    );
    std::thread::sleep(std::time::Duration::from_millis(3));
    assert_eq!(
        mgr.cached_token_info_within(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            std::time::Duration::from_millis(1)
        ),
        None,
        "an entry older than the TTL must not be served"
    );
}

#[test]
fn invalidate_token_info_drops_the_entry() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    mgr.cache_token_info(
        crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        "MockToken".into(),
        "SN1".into(),
    );
    mgr.invalidate_token_info(crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    assert_eq!(mgr.cached_token_info(crate::server::slot_map::BackendSlotId(CkSlotId(0))), None);
}

#[test]
fn reinit_invalidation_drops_entry_and_advances_generation() {
    // T09: the reinit path removes the slot entry AND advances the
    // generation (other slots untouched), so a concurrent old-generation
    // lookup cannot reinsert stale label/serial afterwards.
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
    let other = crate::server::slot_map::BackendSlotId(CkSlotId(1));
    mgr.cache_token_info(slot, "Old".into(), "SN".into());
    mgr.cache_token_info(other, "Other".into(), "SN2".into());
    let before = mgr.authz_generation();
    mgr.invalidate_token_info_on_reinit(slot);
    assert_eq!(mgr.cached_token_info(slot), None);
    assert_eq!(
        mgr.cached_token_info(other),
        Some(("Other".into(), "SN2".into())),
        "other slots are unaffected by reinit invalidation"
    );
    assert_eq!(mgr.authz_generation(), before + 1);
}

#[test]
fn generation_checked_publication_skips_stale_lookup() {
    // T09: capture → reinit → publish must skip (stale); capture →
    // publish with no intervening reinit must store.
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
    let stale = mgr.authz_generation();
    mgr.cache_token_info(slot, "Old".into(), "SN".into());
    mgr.invalidate_token_info_on_reinit(slot);
    assert!(!mgr.cache_token_info_if_generation(slot, "Old".into(), "SN".into(), stale));
    assert_eq!(
        mgr.cached_token_info(slot),
        None,
        "a lookup started before reinit must not reinsert stale label/serial"
    );
    let fresh = mgr.authz_generation();
    assert!(mgr.cache_token_info_if_generation(slot, "New".into(), "SN".into(), fresh));
    assert_eq!(
        mgr.cached_token_info(slot),
        Some(("New".into(), "SN".into())),
        "a lookup at the current generation publishes normally"
    );
}

#[tokio::test]
async fn capacity_eviction_skips_contexts_with_open_backend_sessions() {
    // M4: the inline capacity-eviction path must NOT drop an expired context
    // that still holds open backend sessions — it cannot close them (no backend
    // ref here), so doing so would leak them. Those are left to the background
    // reaper (evict_expired), which closes them properly once they pass the
    // idle cap (D4). At capacity with only
    // such a context present, creation is rejected rather than leaking.
    let mgr = ContextManager::new(std::time::Duration::from_millis(1), 1);
    let ctx_a = mgr.create_context(None).await.unwrap();
    mgr.get_context(&ctx_a, |c| {
        c.register_session(BackendHandle(100), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await; // expire ctx_a

    let result = mgr.create_context(None).await;
    assert!(result.is_err(), "must not inline-evict a context with open backend sessions");
    assert!(
        mgr.get_context(&ctx_a, |_| ()).await.is_some(),
        "ctx_a with an open backend session must survive inline capacity-eviction"
    );
}

#[tokio::test]
async fn capacity_eviction_reclaims_sessionless_expired_contexts() {
    // A sessionless expired context leaks nothing, so it IS reclaimed inline to
    // make room (M4).
    let mgr = ContextManager::new(std::time::Duration::from_millis(1), 1);
    let ctx_a = mgr.create_context(None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await; // expire ctx_a

    let ctx_b = mgr.create_context(None).await;
    assert!(ctx_b.is_ok(), "a sessionless expired context must be inline-reclaimed");
    assert!(
        mgr.get_context(&ctx_a, |_| ()).await.is_none(),
        "the sessionless expired context should be evicted"
    );
}

#[tokio::test]
async fn create_and_get_context() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id = mgr.create_context(None).await.unwrap();
    let result = mgr.get_context(&id, |ctx| ctx.id.clone()).await;
    assert_eq!(result, Some(id));
}

#[tokio::test]
async fn unknown_context_returns_none() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let fake = ClientContextId("nonexistent".into());
    assert!(mgr.get_context(&fake, |_| ()).await.is_none());
}

#[tokio::test]
async fn remove_context() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id = mgr.create_context(None).await.unwrap();
    assert!(mgr.remove_context(&id).is_some());
    assert!(mgr.get_context(&id, |_| ()).await.is_none());
}

#[test]
fn teardown_collects_backend_sessions() {
    let mut ctx = LogicalClientInstance::new(None);
    ctx.session_handles.insert(BackendHandle(100));
    ctx.session_handles.insert(BackendHandle(200));
    let sessions = ctx.teardown();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.contains(&100));
    assert!(sessions.contains(&200));
}

#[test]
fn teardown_with_no_sessions_returns_empty() {
    let mut ctx = LogicalClientInstance::new(None);
    let sessions = ctx.teardown();
    assert!(sessions.is_empty());
}

#[test]
fn teardown_clears_session_handles() {
    let mut ctx = LogicalClientInstance::new(None);
    let virt = ctx.session_handles.insert(BackendHandle(50));
    let _ = ctx.teardown();
    assert_eq!(ctx.session_handles.resolve(virt), None);
}

#[test]
fn teardown_clears_object_handles() {
    let mut ctx = LogicalClientInstance::new(None);
    let virt = ctx.map_test_object(BackendHandle(77));
    let _ = ctx.teardown();
    assert_eq!(ctx.mapped_handle(virt), None);
}

#[test]
fn teardown_clears_login_state() {
    let mut ctx = LogicalClientInstance::new(None);
    ctx.login_state.insert(crate::server::slot_map::BackendSlotId(CkSlotId(1)), LoginState::User);
    ctx.login_state.insert(crate::server::slot_map::BackendSlotId(CkSlotId(2)), LoginState::So);
    let _ = ctx.teardown();
    assert!(ctx.login_state.is_empty());
}

#[test]
fn teardown_clears_message_operation_shapes() {
    let mut ctx = LogicalClientInstance::new(None);
    let session = ctx.session_handles.insert(BackendHandle(50));
    ctx.message_operations.insert(
        (session, MessageOperation::Encrypt),
        Arc::new(Mutex::new(MessageOperationState { shape: Some(MessageParameterShape::Gcm) })),
    );

    let _ = ctx.teardown();

    assert!(ctx.message_operations.is_empty());
}

#[test]
fn remove_session_evicts_only_its_message_operation_shapes() {
    let mut ctx = LogicalClientInstance::new(None);
    let session_a = ctx.session_handles.insert(BackendHandle(10));
    let session_b = ctx.session_handles.insert(BackendHandle(20));
    for session in [session_a, session_b] {
        ctx.message_operations.insert(
            (session, MessageOperation::Encrypt),
            Arc::new(Mutex::new(MessageOperationState { shape: Some(MessageParameterShape::Gcm) })),
        );
    }

    ctx.remove_session(session_a);

    assert!(!ctx.message_operations.contains_key(&(session_a, MessageOperation::Encrypt)));
    assert!(ctx.message_operations.contains_key(&(session_b, MessageOperation::Encrypt)));
}

#[test]
fn remove_session_evicts_only_its_recorded_session_objects() {
    // B2: closing a session evicts the session objects recorded under it, but
    // leaves other sessions' objects (and unrecorded token objects) intact.
    let mut ctx = LogicalClientInstance::new(None);
    let session_a = ctx.session_handles.insert(BackendHandle(10));
    let session_b = ctx.session_handles.insert(BackendHandle(20));

    let sess_obj_a = ctx.map_test_object(BackendHandle(100));
    let sess_obj_b = ctx.map_test_object(BackendHandle(200));
    let token_obj = ctx.map_test_object(BackendHandle(300)); // not recorded
    ctx.record_session_object(session_a, sess_obj_a);
    ctx.record_session_object(session_b, sess_obj_b);

    ctx.remove_session(session_a);

    assert_eq!(ctx.mapped_handle(sess_obj_a), None, "A's session object evicted");
    assert_eq!(
        ctx.mapped_handle(sess_obj_b),
        Some(BackendHandle(200)),
        "B's session object untouched"
    );
    assert_eq!(
        ctx.mapped_handle(token_obj),
        Some(BackendHandle(300)),
        "unrecorded (token) object persists"
    );
}

#[test]
fn remove_sessions_for_slot_evicts_their_session_objects() {
    let mut ctx = LogicalClientInstance::new(None);
    let session = ctx.session_handles.insert(BackendHandle(11));
    ctx.session_slots.insert(session, crate::server::slot_map::BackendSlotId(CkSlotId(7)));
    let obj = ctx.map_test_object(BackendHandle(111));
    ctx.record_session_object(session, obj);

    ctx.remove_sessions_for_slot(crate::server::slot_map::BackendSlotId(CkSlotId(7)));

    assert_eq!(ctx.mapped_handle(obj), None, "slot-close evicts session objects");
}

#[test]
fn remove_sessions_for_slot_evicts_only_target_message_operation_shapes() {
    let mut ctx = LogicalClientInstance::new(None);
    let target = ctx.session_handles.insert(BackendHandle(11));
    let other = ctx.session_handles.insert(BackendHandle(12));
    ctx.session_slots.insert(target, crate::server::slot_map::BackendSlotId(CkSlotId(7)));
    ctx.session_slots.insert(other, crate::server::slot_map::BackendSlotId(CkSlotId(8)));
    for session in [target, other] {
        ctx.message_operations.insert(
            (session, MessageOperation::Encrypt),
            Arc::new(Mutex::new(MessageOperationState { shape: Some(MessageParameterShape::Gcm) })),
        );
    }

    ctx.remove_sessions_for_slot(crate::server::slot_map::BackendSlotId(CkSlotId(7)));

    assert!(!ctx.message_operations.contains_key(&(target, MessageOperation::Encrypt)));
    assert!(ctx.message_operations.contains_key(&(other, MessageOperation::Encrypt)));
}

#[test]
fn session_and_object_handle_spaces_are_independent() {
    let mut ctx = LogicalClientInstance::new(None);
    let svirt = ctx.session_handles.insert(BackendHandle(1));
    let ovirt = ctx.map_test_object(BackendHandle(1));
    assert_eq!(ctx.session_handles.resolve(svirt), Some(BackendHandle(1)));
    assert_eq!(ctx.mapped_handle(ovirt), Some(BackendHandle(1)));
    assert_eq!(ctx.session_handles.resolve(ovirt), ctx.mapped_handle(svirt));
}

#[test]
fn identity_is_stored_on_context() {
    let ctx = LogicalClientInstance::new(Some("alice".into()));
    assert_eq!(ctx.authenticated_identity, Some("alice".to_string()));
}

#[test]
fn context_without_identity_has_none() {
    let ctx = LogicalClientInstance::new(None);
    assert!(ctx.authenticated_identity.is_none());
}

#[tokio::test]
async fn multiple_contexts_are_isolated() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id1 = mgr.create_context(None).await.unwrap();
    let id2 = mgr.create_context(None).await.unwrap();
    let virt =
        mgr.get_context(&id1, |ctx| ctx.session_handles.insert(BackendHandle(42))).await.unwrap();
    let resolved_in_ctx2 =
        mgr.get_context(&id2, |ctx| ctx.session_handles.resolve(virt)).await.unwrap();
    assert_eq!(resolved_in_ctx2, None);
}

#[tokio::test]
async fn remove_context_removes_exactly_one() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id1 = mgr.create_context(None).await.unwrap();
    let id2 = mgr.create_context(None).await.unwrap();
    mgr.remove_context(&id1);
    assert!(mgr.get_context(&id1, |_| ()).await.is_none());
    assert!(mgr.get_context(&id2, |_| ()).await.is_some());
}

#[tokio::test]
async fn evict_expired_removes_stale_context() {
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_types::CkMechanismType;

    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
        Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    let mgr = ContextManager::new(std::time::Duration::from_secs(0), 0);
    let id = mgr.create_context(None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    let evicted = mgr.evict_expired(&backend).await;
    assert!(evicted.contains(&id));
    assert!(mgr.get_context(&id, |_| ()).await.is_none());
}

#[tokio::test]
async fn evict_expired_keeps_recently_active_context() {
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_types::CkMechanismType;

    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
        Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id = mgr.create_context(None).await.unwrap();
    let evicted = mgr.evict_expired(&backend).await;
    assert!(!evicted.contains(&id));
    assert!(mgr.get_context(&id, |_| ()).await.is_some());
}

#[tokio::test]
async fn evict_expired_bounded_under_wedged_backend() {
    // W1-C2-03: a backend wedged on logout AND close must not stall lease
    // reaping — eviction completes within the teardown bound and the
    // context does not accumulate. The idle cap is zero so
    // the session-holding context is reapable past the cap (D4) and this
    // exercises teardown-on-reap.
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_backend::Pkcs11Backend as _;

    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    // Wedge both teardown calls far beyond the test timeout. (The test
    // runtime waits for parked blocking threads, so keep the wedge short.)
    mock.set_close_session_delay(std::time::Duration::from_secs(3));
    mock.set_logout_delay(std::time::Duration::from_secs(3));
    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = Arc::clone(&mock) as _;

    let mgr = ContextManager::new_with_max_context_idle(
        std::time::Duration::from_secs(0),
        0,
        std::time::Duration::ZERO,
    );
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
    let id = mgr.create_context(None).await.unwrap();
    // Give the context a backend session and a login so teardown has both
    // a session to close and a last-holder logout to attempt.
    let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
    mock.login(session, CkUserType::User, Some(b"1234")).unwrap();
    mgr.get_context(&id, |ctx| {
        ctx.register_session(
            BackendHandle(session.0),
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        );
        ctx.login_state
            .insert(crate::server::slot_map::BackendSlotId(CkSlotId(0)), LoginState::User);
    })
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let start = std::time::Instant::now();
    let evicted =
        mgr.evict_expired_with_timeout(&backend, std::time::Duration::from_millis(100)).await;
    let elapsed = start.elapsed();

    assert!(evicted.contains(&id), "wedged context must still be reaped");
    assert!(mgr.get_context(&id, |_| ()).await.is_none(), "reaped context must not accumulate");
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "eviction must be bounded, took {elapsed:?} against a 3s-wedged backend"
    );
    mock.clear_close_session_delay();
    mock.clear_logout_delay();
}

#[tokio::test]
async fn evict_expired_closes_backend_sessions() {
    // W1-C2-03 (no-regression): bounded teardown still reaps backend
    // sessions on a healthy backend. The idle cap is zero
    // so the session-holding context is reapable past the cap (D4).
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_backend::Pkcs11Backend as _;

    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = Arc::clone(&mock) as _;

    let mgr = ContextManager::new_with_max_context_idle(
        std::time::Duration::from_secs(0),
        0,
        std::time::Duration::ZERO,
    );
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
    let id = mgr.create_context(None).await.unwrap();
    let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
    mgr.get_context(&id, |ctx| {
        ctx.register_session(
            BackendHandle(session.0),
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        );
    })
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let evicted = mgr.evict_expired(&backend).await;
    assert!(evicted.contains(&id));
    assert_eq!(mock.open_session_count(), 0, "backend session must be reaped");
    assert_eq!(mock.close_session_call_count(), 1);
}

#[tokio::test]
async fn evict_expired_skips_context_with_in_flight_operation() {
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_types::CkMechanismType;

    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
        Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    // Zero lease: the context is "expired" the instant any time elapses, so this
    // isolates the in-flight guard as the only thing keeping it alive.
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(0), 0));
    let id = mgr.create_context(None).await.unwrap();

    // Long backend op in flight → must NOT be reaped mid-call (the bug this fixes:
    // DH/RSA keygen longer than the lease was evicted out from under itself).
    let guard = mgr.begin_operation(&id).expect("context exists");
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let evicted = mgr.evict_expired(&backend).await;
    assert!(!evicted.contains(&id), "in-flight context must not be evicted mid-call");
    assert!(mgr.get_context(&id, |_| ()).await.is_some());

    // Once the op finishes, the context is reapable again.
    drop(guard);
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let evicted = mgr.evict_expired(&backend).await;
    assert!(evicted.contains(&id), "context reapable after the in-flight op ends");
}

#[tokio::test]
async fn evict_expired_skips_session_holding_context_idle_past_lease() {
    // D4: a context holding open backend sessions is live work — sitting
    // idle past the lease between calls must not get it reaped by the
    // background reaper (parity with the capacity-eviction path, M4).
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_backend::Pkcs11Backend as _;
    use pkcs11_proxy_ng_types::CkMechanismType;

    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = Arc::clone(&mock) as _;

    let mgr = ContextManager::new(std::time::Duration::from_millis(10), 0);
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
    let id = mgr.create_context(None).await.unwrap();
    let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
    let virtual_session = mgr
        .get_context(&id, |ctx| {
            ctx.register_session(
                BackendHandle(session.0),
                crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            )
        })
        .await
        .expect("context exists");
    // Idle far past the 10ms lease, far under the idle cap.
    mgr.get_context(&id, |ctx| {
        ctx.last_active = std::time::Instant::now() - std::time::Duration::from_secs(1);
    })
    .await;

    let evicted = mgr.evict_expired(&backend).await;
    assert!(
        !evicted.contains(&id),
        "session-holding context idle past lease must survive evict_expired"
    );
    // Still usable: the virtual session still resolves and the backend
    // session was never closed.
    assert_eq!(
        mgr.get_context(&id, |ctx| ctx.session_handles.resolve(virtual_session)).await,
        Some(Some(BackendHandle(session.0))),
        "surviving context must remain usable"
    );
    assert_eq!(mock.open_session_count(), 1, "backend session must stay open");
    assert_eq!(mock.close_session_call_count(), 0, "reaper must not close the live session");
}

#[tokio::test]
async fn evict_expired_reaps_session_holding_context_past_the_idle_cap() {
    // D4 bound: the session-holding exemption cannot leak forever — idle
    // past the cap (24h in production, shrunk to 1s here) the context is
    // reaped even though it still holds an open backend session, and
    // teardown closes that session. Age alone never costs a client its
    // sessions: an application up for days may idle overnight.
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_backend::Pkcs11Backend as _;
    use pkcs11_proxy_ng_types::CkMechanismType;

    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = Arc::clone(&mock) as _;

    let mgr = ContextManager::new_with_max_context_idle(
        std::time::Duration::from_millis(10),
        0,
        std::time::Duration::from_secs(1),
    );
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
    let id = mgr.create_context(None).await.unwrap();
    let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
    mgr.get_context(&id, |ctx| {
        ctx.register_session(
            BackendHandle(session.0),
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        );
    })
    .await;

    // Older than the cap and idle past the lease, but not past the cap.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    mgr.get_context(&id, |ctx| {
        ctx.last_active = std::time::Instant::now() - std::time::Duration::from_millis(100);
    })
    .await;
    let evicted = mgr.evict_expired(&backend).await;
    assert!(!evicted.contains(&id), "session-holding context under the idle cap must survive");

    // Idle past the cap: reaped even though it holds a session; teardown
    // closes the backend session.
    mgr.get_context(&id, |ctx| {
        ctx.last_active = std::time::Instant::now() - std::time::Duration::from_secs(2);
    })
    .await;
    let evicted = mgr.evict_expired(&backend).await;
    assert!(evicted.contains(&id), "session-holding context past the idle cap must be evicted");
    assert!(mgr.get_context(&id, |_| ()).await.is_none());
    assert_eq!(mock.open_session_count(), 0, "backend session must be reaped at the cap");
    assert_eq!(mock.close_session_call_count(), 1);
}

#[tokio::test]
async fn slot_registration_and_resolution() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(7))).await;
    let virtual_slot =
        mgr.to_virtual_slot(crate::server::slot_map::BackendSlotId(CkSlotId(7))).await;
    assert!(virtual_slot.is_some());
    let resolved_back = mgr.resolve_slot(virtual_slot.unwrap()).await;
    assert_eq!(resolved_back, Some(crate::server::slot_map::BackendSlotId(CkSlotId(7))));
}

#[tokio::test]
async fn virtual_slots_returns_all_registered() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(1))).await;
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(2))).await;
    mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(3))).await;
    let slots = mgr.virtual_slots().await;
    assert_eq!(slots.len(), 3);
}

#[tokio::test]
async fn identity_stored_in_context() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id = mgr.create_context(Some("carol".into())).await.unwrap();
    let identity = mgr.get_context(&id, |ctx| ctx.authenticated_identity.clone()).await.unwrap();
    assert_eq!(identity, Some("carol".into()));
}

#[test]
fn login_state_defaults_to_empty() {
    let ctx = LogicalClientInstance::new(None);
    assert!(ctx.login_state.is_empty(), "new context starts with no login state");
}

#[test]
fn login_state_can_be_set_and_read_per_slot() {
    let mut ctx = LogicalClientInstance::new(None);
    ctx.login_state.insert(crate::server::slot_map::BackendSlotId(CkSlotId(1)), LoginState::User);
    ctx.login_state.insert(crate::server::slot_map::BackendSlotId(CkSlotId(2)), LoginState::So);
    assert_eq!(
        ctx.login_state.get(&crate::server::slot_map::BackendSlotId(CkSlotId(1))),
        Some(&LoginState::User)
    );
    assert_eq!(
        ctx.login_state.get(&crate::server::slot_map::BackendSlotId(CkSlotId(2))),
        Some(&LoginState::So)
    );
    assert_eq!(ctx.login_state.get(&crate::server::slot_map::BackendSlotId(CkSlotId(3))), None);
}

#[tokio::test]
async fn login_state_is_isolated_per_context() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id1 = mgr.create_context(None).await.unwrap();
    let id2 = mgr.create_context(None).await.unwrap();
    mgr.get_context(&id1, |ctx| {
        ctx.login_state
            .insert(crate::server::slot_map::BackendSlotId(CkSlotId(0)), LoginState::User);
    })
    .await
    .unwrap();
    let state_in_ctx2 = mgr
        .get_context(&id2, |ctx| {
            ctx.login_state.get(&crate::server::slot_map::BackendSlotId(CkSlotId(0))).copied()
        })
        .await
        .unwrap();
    assert_eq!(state_in_ctx2, None, "ctx2 must not see ctx1 login state");
}

#[test]
fn login_state_variants_are_distinct() {
    assert_ne!(LoginState::Public, LoginState::User);
    assert_ne!(LoginState::Public, LoginState::So);
    assert_ne!(LoginState::User, LoginState::So);
}

#[test]
fn teardown_clears_login_state_for_all_slots() {
    let mut ctx = LogicalClientInstance::new(None);
    for i in 0..5 {
        ctx.login_state
            .insert(crate::server::slot_map::BackendSlotId(CkSlotId(i as u64)), LoginState::User);
    }
    let _ = ctx.teardown();
    assert!(ctx.login_state.is_empty(), "teardown must clear all per-slot login state");
}

#[test]
fn virtual_session_handle_not_visible_after_teardown() {
    let mut ctx = LogicalClientInstance::new(None);
    let virt = ctx.session_handles.insert(BackendHandle(10));
    let _ = ctx.teardown();
    assert_eq!(
        ctx.session_handles.resolve(virt),
        None,
        "teardown must invalidate virtual session handles"
    );
}

#[test]
fn virtual_object_handle_not_visible_after_teardown() {
    let mut ctx = LogicalClientInstance::new(None);
    let virt = ctx.map_test_object(BackendHandle(20));
    let _ = ctx.teardown();
    assert_eq!(ctx.mapped_handle(virt), None, "teardown must invalidate virtual object handles");
}

#[tokio::test]
async fn virtual_handles_from_removed_context_invisible_in_other_context() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let id1 = mgr.create_context(None).await.unwrap();
    let id2 = mgr.create_context(None).await.unwrap();
    let virt =
        mgr.get_context(&id1, |ctx| ctx.session_handles.insert(BackendHandle(99))).await.unwrap();
    mgr.remove_context(&id1);
    let resolved = mgr.get_context(&id2, |ctx| ctx.session_handles.resolve(virt)).await.unwrap();
    assert_eq!(resolved, None, "removed context handles must not bleed into other contexts");
}

#[tokio::test]
async fn concurrent_context_creation_all_unique() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let m = mgr.clone();
        tasks.push(tokio::spawn(async move { m.create_context(None).await.unwrap() }));
    }
    let mut ids = Vec::new();
    for t in tasks {
        ids.push(t.await.unwrap());
    }
    let mut deduped = ids.clone();
    deduped.sort_by(|a, b| a.0.cmp(&b.0));
    deduped.dedup_by(|a, b| a.0 == b.0);
    assert_eq!(deduped.len(), 20, "all context IDs must be unique");
}

#[tokio::test]
async fn concurrent_get_context_from_multiple_readers() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let id = mgr.create_context(Some("shared".into())).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let m = mgr.clone();
        let id_clone = ClientContextId(id.0.clone());
        tasks.push(tokio::spawn(async move {
            m.get_context(&id_clone, |ctx| ctx.authenticated_identity.clone()).await
        }));
    }
    for t in tasks {
        let result = t.await.unwrap();
        assert_eq!(result, Some(Some("shared".to_string())));
    }
}

#[tokio::test]
async fn evict_expired_concurrent_with_new_context_creation() {
    use std::collections::HashSet;

    use pkcs11_proxy_ng_backend::MockBackend;

    // W1-C2-12: the churn must assert post-churn invariants, not merely
    // "did not hang": every created context is evicted exactly once, no
    // phantom or duplicate evictions occur, and the final drain reaps
    // everything (no leaked leases).
    let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
        Arc::new(MockBackend::default_test());
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_millis(1), 0));
    let mgr_clone = mgr.clone();
    let backend_clone = backend.clone();
    let evict_task = tokio::spawn(async move {
        let mut evicted = Vec::new();
        for _ in 0..50 {
            evicted.extend(mgr_clone.evict_expired(&backend_clone).await);
            tokio::task::yield_now().await;
        }
        evicted
    });
    let mut created = Vec::new();
    for _ in 0..50 {
        // max_contexts == 0 is unlimited: creation is infallible here, and
        // a silent `let _ =` would hide a shortfall in the accounting below.
        created.push(mgr.create_context(None).await.unwrap());
        tokio::task::yield_now().await;
    }
    let mut evicted: Vec<ClientContextId> = evict_task.await.unwrap();

    // No duplicate context ids at creation.
    let created_set: HashSet<ClientContextId> = created.iter().cloned().collect();
    assert_eq!(created_set.len(), 50, "all 50 created context ids must be unique");
    // Every eviction names a created context, and none repeats.
    let mut evicted_set = HashSet::new();
    for id in &evicted {
        assert!(created_set.contains(id), "evicted id must have been created: {id:?}");
        assert!(evicted_set.insert(id.clone()), "context evicted twice: {id:?}");
    }

    // Final drain: past the 1ms lease, one evict round reaps stragglers;
    // loop (bounded) so a scheduling hiccup cannot flake the test. The
    // count/id reads below do not touch leases (unlike `get_context`).
    for _ in 0..10 {
        if mgr.context_count() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        for id in mgr.evict_expired(&backend).await {
            assert!(created_set.contains(&id), "drained id must have been created: {id:?}");
            assert!(evicted_set.insert(id.clone()), "context evicted twice: {id:?}");
            evicted.push(id);
        }
    }
    assert_eq!(mgr.context_count(), 0, "final drain must reap every context (no leaked leases)");
    assert!(mgr.context_ids().is_empty(), "no context ids may survive the drain");
    assert_eq!(evicted_set, created_set, "every created context must be evicted exactly once");
}

#[test]
fn teardown_returns_correct_backend_session_handles() {
    let mut ctx = LogicalClientInstance::new(None);
    ctx.session_handles.insert(BackendHandle(5));
    ctx.session_handles.insert(BackendHandle(7));
    ctx.session_handles.insert(BackendHandle(9));
    let backend_handles = ctx.teardown();
    let mut sorted = backend_handles.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        vec![5, 7, 9],
        "teardown must return backend session handles for caller to close"
    );
}

// --- per-object ObjectMetadata cache (G3, I2) ---

fn make_session_meta(uid: Vec<u8>) -> super::ObjectMetadata {
    super::ObjectMetadata {
        unique_id: Some(uid.into()),
        class: Some(pkcs11_proxy_ng_types::CkObjectClass::SECRET_KEY),
        is_token: false,
    }
}

fn make_token_meta(uid: Vec<u8>) -> super::ObjectMetadata {
    super::ObjectMetadata {
        unique_id: Some(uid.into()),
        class: Some(pkcs11_proxy_ng_types::CkObjectClass::SECRET_KEY),
        is_token: true,
    }
}

#[tokio::test]
async fn object_metadata_miss_returns_none() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();
    assert_eq!(
        mgr.object_metadata(&ctx_id, 42).await.and_then(|m| m.unique_id),
        None,
        "a virtual object that was never cached must return None"
    );
}

#[tokio::test]
async fn object_metadata_session_object_round_trip() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();
    let object =
        mgr.get_context(&ctx_id, |ctx| ctx.map_test_object(BackendHandle(7))).await.unwrap();
    let uid = vec![0xde, 0xad, 0xbe, 0xef];
    mgr.cache_object_metadata(
        &ctx_id,
        object.0,
        make_session_meta(uid.clone()),
        mgr.begin_metadata_read(),
    )
    .await;
    assert_eq!(
        mgr.object_metadata(&ctx_id, object.0).await.and_then(|m| m.unique_id),
        Some(SecretBytes::new(uid)),
        "a cached session-object metadata must be returned by object_metadata"
    );
}

#[tokio::test]
async fn object_metadata_token_object_cached_within_generation() {
    // W1-L13-18: token objects (is_token=true) ARE cached, gated by the
    // authz generation — reuse within the generation avoids a backend
    // round-trip; revocation invalidates. Session-object entries are
    // generation-independent and survive revocation.
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();
    let token =
        mgr.get_context(&ctx_id, |ctx| ctx.map_test_object(BackendHandle(9))).await.unwrap();
    let session =
        mgr.get_context(&ctx_id, |ctx| ctx.map_test_object(BackendHandle(7))).await.unwrap();
    let uid = vec![0xde, 0xad, 0xbe, 0xef];
    mgr.cache_object_metadata(
        &ctx_id,
        token.0,
        make_token_meta(uid.clone()),
        mgr.begin_metadata_read(),
    )
    .await;
    assert_eq!(
        mgr.object_metadata(&ctx_id, token.0).await.and_then(|m| m.unique_id),
        Some(SecretBytes::new(uid)),
        "token object metadata must be cached within the authz generation"
    );

    // A session-object entry in the same context is generation-independent.
    mgr.cache_object_metadata(
        &ctx_id,
        session.0,
        make_session_meta(vec![0xaa]),
        mgr.begin_metadata_read(),
    )
    .await;

    // Revocation invalidates the token entry (eagerly dropped: reads as a
    // miss) while the session entry survives.
    mgr.revoke_authz_generation();
    assert_eq!(
        mgr.object_metadata(&ctx_id, token.0).await.and_then(|m| m.unique_id),
        None,
        "revoking the authz generation must invalidate cached token metadata"
    );
    assert!(
        mgr.object_metadata(&ctx_id, session.0).await.is_some(),
        "revocation must not evict session-object entries"
    );
}

#[tokio::test]
async fn object_metadata_evicted_on_session_close() {
    // When a virtual session closes, its session objects (and their cached
    // metadata) must be evicted so a recycled virtual handle cannot return
    // stale metadata (G3, B2).
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();

    // Register a virtual session and a session object within it.
    let (session_vh, obj_vh) = mgr
        .get_context(&ctx_id, |ctx| {
            let s = ctx.session_handles.insert(BackendHandle(1));
            let o = ctx.map_test_object(BackendHandle(100));
            ctx.record_session_object(s, o);
            (s, o)
        })
        .await
        .unwrap();

    // Cache the metadata for the session object.
    mgr.cache_object_metadata(
        &ctx_id,
        obj_vh.0,
        make_session_meta(vec![1, 2, 3]),
        mgr.begin_metadata_read(),
    )
    .await;
    assert!(
        mgr.object_metadata(&ctx_id, obj_vh.0).await.is_some(),
        "metadata should be cached before session close"
    );

    // Close the session — its session objects are evicted.
    mgr.get_context(&ctx_id, |ctx| ctx.remove_session(session_vh)).await;

    assert_eq!(
        mgr.object_metadata(&ctx_id, obj_vh.0).await.and_then(|m| m.unique_id),
        None,
        "metadata must be evicted when the owning session closes"
    );
}

/// The provider may use the numbers again after a login ended, so what was read
/// before says nothing about the object that has the number now.
#[tokio::test]
async fn object_metadata_read_before_a_login_ended_is_not_kept() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();
    let slot = BackendSlotId(CkSlotId(7));
    let object = mgr
        .get_context(&ctx_id, |ctx| {
            let session = ctx.register_session(BackendHandle(1), slot);
            ctx.register_object(session, BackendHandle(100))
        })
        .await
        .unwrap();
    for meta in [make_session_meta(vec![1]), make_token_meta(vec![1])] {
        let read = mgr.begin_metadata_read();
        mgr.get_context(&ctx_id, |ctx| ctx.login_ended(slot)).await;
        mgr.cache_object_metadata(&ctx_id, object.0, meta.clone(), read).await;
        assert!(mgr.object_metadata(&ctx_id, object.0).await.is_none(), "{meta:?}");
        let read = mgr.begin_metadata_read();
        mgr.cache_object_metadata(&ctx_id, object.0, meta.clone(), read).await;
        assert!(mgr.object_metadata(&ctx_id, object.0).await.is_some(), "{meta:?}");
    }
}

/// A token object that was destroyed during the read must not stay cached.
#[tokio::test]
async fn token_metadata_read_before_a_revocation_is_not_used() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();
    let object =
        mgr.get_context(&ctx_id, |ctx| ctx.map_test_object(BackendHandle(9))).await.unwrap();
    let read = mgr.begin_metadata_read();
    mgr.revoke_authz_generation();
    mgr.cache_object_metadata(&ctx_id, object.0, make_token_meta(vec![1]), read).await;
    assert!(mgr.object_metadata(&ctx_id, object.0).await.is_none());
}

/// One slot's login says nothing about the objects of another slot.
#[test]
fn a_login_that_ends_keeps_the_other_slots() {
    let mut ctx = LogicalClientInstance::new(None);
    let slots = [BackendSlotId(CkSlotId(1)), BackendSlotId(CkSlotId(2))];
    let [ended, other] = slots.map(|slot| {
        let session = ctx.register_session(BackendHandle(slot.0.0), slot);
        let object = ctx.register_object(session, BackendHandle(5));
        ctx.created_objects.insert(object);
        ctx.object_metadata.insert(object, make_session_meta(vec![1]));
        ctx.attr_cache.insert((object, CkAttributeType::CLASS), make_cached_attr(vec![4], 0));
        object
    });
    ctx.login_ended(slots[0]);
    for (object, known) in [(ended, false), (other, true)] {
        assert_eq!(ctx.created_objects.contains(&object), known);
        assert_eq!(ctx.object_metadata.contains_key(&object), known);
        assert_eq!(ctx.attr_cache.contains_key(&(object, CkAttributeType::CLASS)), known);
        assert!(ctx.object_handles.resolve(object).is_some(), "some providers keep the object");
    }
}

#[tokio::test]
async fn cache_object_metadata_noop_for_missing_context() {
    // Caching metadata for a non-existent context must not panic.
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let gone = ClientContextId("nonexistent".into());
    mgr.cache_object_metadata(&gone, 1, make_session_meta(vec![0xff]), mgr.begin_metadata_read())
        .await; // must not panic
    assert_eq!(mgr.object_metadata(&gone, 1).await.and_then(|m| m.unique_id), None);
}

// --- per-object attribute cache (R2 coalescer, Task 1) ---

fn make_cached_attr(value: Vec<u8>, rv: u64) -> super::CachedAttr {
    super::CachedAttr { value: SecretBytes::new(value), ck_rv: rv }
}

#[tokio::test]
async fn attr_cache_put_then_get_round_trips() {
    // attr_cache_put followed by attr_cache_get must return an entry with the
    // exact same value bytes and ck_rv (R2, Task 1).
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();
    let object: u64 = 42;
    let attr = CkAttributeType::CLASS;
    let entry = make_cached_attr(vec![0x03, 0x00, 0x00, 0x00], 0);

    mgr.attr_cache_put(&ctx_id, object, attr, entry.clone()).await;
    let result = mgr.attr_cache_get(&ctx_id, object, attr).await;

    let result = result.expect("a cached entry must be returned on a hit");
    assert_eq!(result.value, entry.value, "round-tripped value bytes must match");
    assert_eq!(result.ck_rv, entry.ck_rv, "round-tripped ck_rv must match");
}

#[tokio::test]
async fn attr_cache_miss_returns_none() {
    // A get for an object/attr pair that was never put must return None.
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();
    let result = mgr.attr_cache_get(&ctx_id, 99, CkAttributeType::TOKEN).await;
    assert!(result.is_none(), "a cache miss must return None");
}

#[tokio::test]
async fn attr_cache_invalidate_object_drops_only_that_object() {
    // attr_cache_invalidate_object(O) must drop only entries whose key is O;
    // a different object's entries must remain (R2, Task 1).
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(None).await.unwrap();

    let obj_a: u64 = 10;
    let obj_b: u64 = 20;
    let attr = CkAttributeType::CLASS;

    mgr.attr_cache_put(&ctx_id, obj_a, attr, make_cached_attr(vec![1], 0)).await;
    mgr.attr_cache_put(&ctx_id, obj_b, attr, make_cached_attr(vec![2], 0)).await;

    mgr.attr_cache_invalidate_object(&ctx_id, obj_a).await;

    assert!(
        mgr.attr_cache_get(&ctx_id, obj_a, attr).await.is_none(),
        "invalidated object's entries must be gone"
    );
    assert!(
        mgr.attr_cache_get(&ctx_id, obj_b, attr).await.is_some(),
        "other object's entries must survive invalidate_object"
    );
}

#[test]
fn attr_cache_cleared_on_teardown() {
    // teardown() must clear attr_cache so no stale entries survive context
    // destruction (R2, Task 1).
    let mut ctx = LogicalClientInstance::new(None);
    let obj = VirtualHandle(55);
    let attr = CkAttributeType::CLASS;
    ctx.attr_cache
        .insert((obj, attr), super::CachedAttr { value: SecretBytes::new(vec![0xff]), ck_rv: 0 });
    let _ = ctx.teardown();
    assert!(ctx.attr_cache.is_empty(), "teardown must clear the attribute cache");
}

#[test]
fn attr_cache_evicted_on_session_close_via_remove_session() {
    // When remove_session() evicts a session object, that object's attr_cache
    // entries must also be evicted so a recycled virtual handle cannot serve
    // stale cached attributes (R2, Task 1, mirrors object_metadata eviction).
    let mut ctx = LogicalClientInstance::new(None);
    let session = ctx.session_handles.insert(BackendHandle(10));
    let obj = ctx.map_test_object(BackendHandle(100));
    ctx.record_session_object(session, obj);

    let attr = CkAttributeType::CLASS;
    ctx.attr_cache.insert(
        (obj, attr),
        super::CachedAttr { value: SecretBytes::new(vec![1, 2, 3]), ck_rv: 0 },
    );

    ctx.remove_session(session);

    assert!(
        !ctx.attr_cache.contains_key(&(obj, attr)),
        "attr_cache entries for a closed session's objects must be evicted"
    );
}

#[test]
fn attr_cache_evicted_on_session_close_via_remove_sessions_for_slot() {
    // When remove_sessions_for_slot() evicts session objects, their attr_cache
    // entries must also be evicted (R2, Task 1).
    let mut ctx = LogicalClientInstance::new(None);
    let session = ctx.session_handles.insert(BackendHandle(11));
    ctx.session_slots.insert(session, crate::server::slot_map::BackendSlotId(CkSlotId(7)));
    let obj = ctx.map_test_object(BackendHandle(111));
    ctx.record_session_object(session, obj);

    let attr = CkAttributeType::TOKEN;
    ctx.attr_cache
        .insert((obj, attr), super::CachedAttr { value: SecretBytes::new(vec![0x01]), ck_rv: 0 });

    ctx.remove_sessions_for_slot(crate::server::slot_map::BackendSlotId(CkSlotId(7)));

    assert!(
        !ctx.attr_cache.contains_key(&(obj, attr)),
        "attr_cache entries evicted by remove_sessions_for_slot"
    );
}

#[tokio::test]
async fn attr_cache_put_noop_for_missing_context() {
    // attr_cache_put on a gone context must not panic.
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let gone = ClientContextId("nonexistent".into());
    mgr.attr_cache_put(&gone, 1, CkAttributeType::CLASS, make_cached_attr(vec![0xff], 0)).await; // must not panic
    assert!(mgr.attr_cache_get(&gone, 1, CkAttributeType::CLASS).await.is_none());
}

#[tokio::test]
async fn attr_cache_clear_empties_all_entries_for_context() {
    // C1: attr_cache_clear must drop ALL entries for the target context, leaving
    // other contexts' entries untouched (used by the C_Logout handler).
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_a = mgr.create_context(None).await.unwrap();
    let ctx_b = mgr.create_context(None).await.unwrap();

    // Populate ctx_a with two attrs across two different objects.
    mgr.attr_cache_put(&ctx_a, 10, CkAttributeType::CLASS, make_cached_attr(vec![1], 0)).await;
    mgr.attr_cache_put(&ctx_a, 20, CkAttributeType::TOKEN, make_cached_attr(vec![1], 0)).await;
    // Populate ctx_b with one attr (must survive ctx_a's clear).
    mgr.attr_cache_put(&ctx_b, 10, CkAttributeType::CLASS, make_cached_attr(vec![2], 0)).await;

    // Clear ctx_a's entire cache.
    mgr.attr_cache_clear(&ctx_a).await;

    // ctx_a's entries must be gone.
    assert!(
        mgr.attr_cache_get(&ctx_a, 10, CkAttributeType::CLASS).await.is_none(),
        "attr_cache_clear must remove all entries for ctx_a (object 10)"
    );
    assert!(
        mgr.attr_cache_get(&ctx_a, 20, CkAttributeType::TOKEN).await.is_none(),
        "attr_cache_clear must remove all entries for ctx_a (object 20)"
    );

    // ctx_b's entry must be untouched.
    assert!(
        mgr.attr_cache_get(&ctx_b, 10, CkAttributeType::CLASS).await.is_some(),
        "attr_cache_clear for ctx_a must not affect ctx_b's entries"
    );
}

#[tokio::test]
async fn attr_cache_clear_noop_for_missing_context() {
    // attr_cache_clear on a non-existent context must not panic (no-op).
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let gone = ClientContextId("nonexistent".into());
    mgr.attr_cache_clear(&gone).await; // must not panic
}

#[tokio::test]
async fn message_transition_restores_shape_when_dropped_before_provider_invocation() {
    let state =
        Arc::new(Mutex::new(MessageOperationState { shape: Some(MessageParameterShape::Gcm) }));

    let guard = Arc::clone(&state).lock_owned().await;
    drop(MessageOperationTransition::begin(guard));

    assert_eq!(state.lock().await.shape, Some(MessageParameterShape::Gcm));
}

#[tokio::test]
async fn message_transition_commits_success_and_restores_explicit_failure() {
    let state =
        Arc::new(Mutex::new(MessageOperationState { shape: Some(MessageParameterShape::Gcm) }));

    {
        let guard = Arc::clone(&state).lock_owned().await;
        let mut transition = MessageOperationTransition::begin(guard);
        transition.mark_started();
        transition.settle(&Ok(()), Some(MessageParameterShape::Ccm));
    }
    assert_eq!(state.lock().await.shape, Some(MessageParameterShape::Ccm));

    {
        let guard = Arc::clone(&state).lock_owned().await;
        let mut transition = MessageOperationTransition::begin(guard);
        transition.mark_started();
        transition.settle::<()>(&Err(CkRv::FUNCTION_FAILED), None);
    }
    assert_eq!(state.lock().await.shape, Some(MessageParameterShape::Ccm));
}

#[tokio::test]
async fn message_transition_clears_shape_when_provider_panics_after_invocation() {
    let state =
        Arc::new(Mutex::new(MessageOperationState { shape: Some(MessageParameterShape::Gcm) }));

    let guard = Arc::clone(&state).lock_owned().await;
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut transition = MessageOperationTransition::begin(guard);
        transition.mark_started();
        panic!("simulated provider panic");
    }));

    assert!(unwind.is_err());
    assert_eq!(state.lock().await.shape, None);
}

#[tokio::test]
async fn message_transition_clears_shape_for_ambiguous_provider_result() {
    let state =
        Arc::new(Mutex::new(MessageOperationState { shape: Some(MessageParameterShape::Gcm) }));

    {
        let guard = Arc::clone(&state).lock_owned().await;
        let mut transition = MessageOperationTransition::begin(guard);
        transition.mark_started();
        transition.settle_ambiguous();
    }

    assert_eq!(state.lock().await.shape, None);
}

#[tokio::test]
async fn close_transition_drop_before_invocation_reactivates_session() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let ctx_id = mgr.create_context(None).await.unwrap();
    let backend = BackendHandle(77);
    let session = mgr
        .get_context(&ctx_id, |ctx| {
            ctx.register_session(backend, crate::server::slot_map::BackendSlotId(CkSlotId(1)))
        })
        .await
        .unwrap();

    let transition = mgr.begin_close_session(&ctx_id, session).unwrap();
    assert_eq!(transition.backend_handle(), backend);
    assert_eq!(
        mgr.get_context(&ctx_id, |ctx| ctx.session_handles.resolve(session)).await,
        Some(None)
    );
    drop(transition);

    assert_eq!(
        mgr.get_context(&ctx_id, |ctx| ctx.session_handles.resolve(session)).await,
        Some(Some(backend))
    );
}

#[tokio::test]
async fn close_transition_terminal_result_removes_session_and_shapes() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let ctx_id = mgr.create_context(None).await.unwrap();
    let backend = BackendHandle(77);
    let session = mgr
        .get_context(&ctx_id, |ctx| {
            ctx.register_session(backend, crate::server::slot_map::BackendSlotId(CkSlotId(1)))
        })
        .await
        .unwrap();
    let operation =
        mgr.message_operation_lock(&ctx_id, session, MessageOperation::Encrypt).await.unwrap();
    operation.lock().await.shape = Some(MessageParameterShape::Gcm);

    let mut transition = mgr.begin_close_session(&ctx_id, session).unwrap();
    transition.mark_started();
    transition.settle(&Ok(()));

    let state = mgr
        .get_context(&ctx_id, |ctx| {
            (
                ctx.session_handles.resolve(session),
                ctx.session_handles.suspended_backend(session),
                ctx.message_operations.keys().any(|(owned_session, _)| *owned_session == session),
            )
        })
        .await
        .unwrap();
    assert_eq!(state, (None, None, false));
}

#[tokio::test]
async fn close_transition_panic_after_invocation_quarantines_session_and_clears_shapes() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let ctx_id = mgr.create_context(None).await.unwrap();
    let backend = BackendHandle(77);
    let session = mgr
        .get_context(&ctx_id, |ctx| {
            ctx.register_session(backend, crate::server::slot_map::BackendSlotId(CkSlotId(1)))
        })
        .await
        .unwrap();
    let operation =
        mgr.message_operation_lock(&ctx_id, session, MessageOperation::Encrypt).await.unwrap();
    operation.lock().await.shape = Some(MessageParameterShape::Gcm);

    let mut transition = mgr.begin_close_session(&ctx_id, session).unwrap();
    transition.mark_started();
    drop(transition);

    let state = mgr
        .get_context(&ctx_id, |ctx| {
            (
                ctx.session_handles.resolve(session),
                ctx.session_handles.suspended_backend(session),
                ctx.message_operations.keys().any(|(owned_session, _)| *owned_session == session),
            )
        })
        .await
        .unwrap();
    assert_eq!(state, (None, Some(backend), false));
}

#[tokio::test]
async fn transient_old_close_completion_cannot_steal_recycled_session_binding() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let ctx_id = mgr.create_context(None).await.unwrap();
    let backend = BackendHandle(77);
    let old = mgr
        .get_context(&ctx_id, |ctx| {
            ctx.register_session(backend, crate::server::slot_map::BackendSlotId(CkSlotId(1)))
        })
        .await
        .unwrap();
    let mut transition = mgr.begin_close_session(&ctx_id, old).unwrap();
    transition.mark_started();

    let new = mgr
        .get_context(&ctx_id, |ctx| {
            ctx.register_session(backend, crate::server::slot_map::BackendSlotId(CkSlotId(1)))
        })
        .await
        .unwrap();
    assert_ne!(new, old);
    transition.settle(&Err(CkRv::FUNCTION_FAILED));

    let state = mgr
        .get_context(&ctx_id, |ctx| {
            (
                ctx.session_handles.resolve(old),
                ctx.session_handles.suspended_backend(old),
                ctx.session_handles.resolve(new),
                ctx.session_handles.resolve_backend(backend),
            )
        })
        .await
        .unwrap();
    assert_eq!(state, (None, Some(backend), Some(backend), Some(new)));
}

#[tokio::test]
async fn terminal_old_close_completion_cannot_remove_recycled_session_binding() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let ctx_id = mgr.create_context(None).await.unwrap();
    let backend = BackendHandle(77);
    let old = mgr
        .get_context(&ctx_id, |ctx| {
            ctx.register_session(backend, crate::server::slot_map::BackendSlotId(CkSlotId(1)))
        })
        .await
        .unwrap();
    let mut transition = mgr.begin_close_session(&ctx_id, old).unwrap();
    transition.mark_started();

    let new = mgr
        .get_context(&ctx_id, |ctx| {
            ctx.register_session(backend, crate::server::slot_map::BackendSlotId(CkSlotId(1)))
        })
        .await
        .unwrap();
    assert_ne!(new, old);
    transition.settle(&Ok(()));

    let state = mgr
        .get_context(&ctx_id, |ctx| {
            (
                ctx.session_handles.resolve(old),
                ctx.session_handles.suspended_backend(old),
                ctx.session_handles.resolve(new),
                ctx.session_handles.resolve_backend(backend),
            )
        })
        .await
        .unwrap();
    assert_eq!(state, (None, None, Some(backend), Some(new)));
}

/// W1-L6-04: concurrent reservers cannot exceed the cap — the
/// check-and-reserve is atomic under one lock.
#[tokio::test(flavor = "multi_thread")]
async fn session_quota_reservation_hammer_never_exceeds_cap() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let ctx_id = mgr.create_context(Some("hammer-principal".to_owned())).await.unwrap();
    let _ctx_id = ctx_id;

    const MAX: usize = 8;
    const RACERS: usize = 32;
    let barrier = Arc::new(tokio::sync::Barrier::new(RACERS));
    let handles: Vec<_> = (0..RACERS)
        .map(|_| {
            let mgr = Arc::clone(&mgr);
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                mgr.try_reserve_session_for_principal("hammer-principal", MAX)
            })
        })
        .collect();
    let mut granted = Vec::new();
    for handle in handles {
        if let Some(reservation) = handle.await.unwrap() {
            granted.push(reservation);
        }
    }
    assert_eq!(granted.len(), MAX, "exactly MAX concurrent reservations must be granted, no more");
    // Still at cap while all are held.
    assert!(
        mgr.try_reserve_session_for_principal("hammer-principal", MAX).is_none(),
        "cap must hold while every reservation is outstanding"
    );
    drop(granted);
    // Released reservations free the cap again.
    assert!(
        mgr.try_reserve_session_for_principal("hammer-principal", MAX).is_some(),
        "dropping reservations must free quota"
    );
}

/// W1-L6-04: live sessions count toward the same cap as reservations.
#[tokio::test]
async fn session_quota_reservation_accounts_live_sessions() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let ctx_id = mgr.create_context(Some("live-principal".to_owned())).await.unwrap();
    let slot = BackendSlotId(CkSlotId(0));
    mgr.get_context(&ctx_id, |ctx| {
        ctx.register_session(BackendHandle(11), slot);
        ctx.register_session(BackendHandle(12), slot);
    })
    .await
    .unwrap();

    // Two live sessions: max=2 admits nothing further…
    assert!(
        mgr.try_reserve_session_for_principal("live-principal", 2).is_none(),
        "live sessions must count toward the cap"
    );
    // …max=3 admits exactly one reservation…
    let reservation =
        mgr.try_reserve_session_for_principal("live-principal", 3).expect("one slot free");
    assert!(mgr.try_reserve_session_for_principal("live-principal", 3).is_none());
    // …and releasing it re-opens that slot.
    drop(reservation);
    assert!(mgr.try_reserve_session_for_principal("live-principal", 3).is_some());
}

/// W1-L6-04: reservations are per-principal — one principal at cap does
/// not affect another.
#[tokio::test]
async fn session_quota_reservations_are_per_principal() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let _a = mgr.create_context(Some("quota-alice".to_owned())).await.unwrap();
    let _b = mgr.create_context(Some("quota-bob".to_owned())).await.unwrap();

    let held = mgr.try_reserve_session_for_principal("quota-alice", 1).expect("alice slot");
    assert!(mgr.try_reserve_session_for_principal("quota-alice", 1).is_none());
    assert!(
        mgr.try_reserve_session_for_principal("quota-bob", 1).is_some(),
        "bob must be unaffected by alice's exhausted quota"
    );
    drop(held);
}

/// W1-L13-17: the per-slot holder index tracks acquire/release, and the
/// indexed scan live-verifies candidates (index-only entries miss and
/// are pruned — the index is a hint, never authoritative).
#[tokio::test]
async fn l13_17_holder_index_tracks_acquire_and_release() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let slot = BackendSlotId(CkSlotId(51));
    let a = mgr.create_context(None).await.unwrap();
    let b = mgr.create_context(None).await.unwrap();

    assert_eq!(mgr.first_login_state_for_slot_excluding(slot, &a), None);

    // Index entries WITHOUT live state verify as misses ...
    mgr.note_login_acquired(&a, slot);
    mgr.note_login_acquired(&b, slot);
    assert_eq!(mgr.first_login_state_for_slot_excluding(slot, &a), None);
    // ... and the failed verification prunes the stale ids.
    assert!(
        mgr.slot_login_holders.get(&slot).map(|h| h.is_empty()).unwrap_or(true),
        "stale index entries must be pruned on verified miss"
    );

    // Live state → hit for others, miss for the excluded holder.
    mgr.get_context(&a, |ctx| {
        ctx.login_state.insert(slot, LoginState::User);
    })
    .await;
    mgr.note_login_acquired(&a, slot);
    assert_eq!(mgr.first_login_state_for_slot_excluding(slot, &b), Some(LoginState::User));
    assert_eq!(mgr.first_login_state_for_slot_excluding(slot, &a), None);

    mgr.note_login_released(&a, slot);
    assert_eq!(mgr.first_login_state_for_slot_excluding(slot, &b), None);
}

/// W1-L13-17: the index holds exactly the holders (not all contexts),
/// and the indexed scan agrees with the authoritative full scan for
/// every exclusion.
#[tokio::test]
async fn l13_17_indexed_scan_matches_authoritative_scan() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let slot = BackendSlotId(CkSlotId(52));
    let other_slot = BackendSlotId(CkSlotId(53));
    let mut idle = Vec::new();
    for _ in 0..200 {
        idle.push(mgr.create_context(None).await.unwrap());
    }
    let h1 = mgr.create_context(None).await.unwrap();
    let h2 = mgr.create_context(None).await.unwrap();
    for (id, slot, state) in [(&h1, slot, LoginState::User), (&h2, other_slot, LoginState::So)] {
        mgr.get_context(id, |ctx| {
            ctx.login_state.insert(slot, state);
        })
        .await;
        mgr.note_login_acquired(id, slot);
    }

    // Two slots indexed despite 202 live contexts — the scan input is
    // O(holders), not O(contexts).
    assert_eq!(mgr.slot_login_holders.len(), 2);
    assert_eq!(mgr.slot_login_holders.get(&slot).map(|h| h.len()), Some(1));

    for excluded in idle.iter().chain([&h1, &h2]) {
        assert_eq!(
            mgr.first_login_state_for_slot_excluding(slot, excluded),
            mgr.first_login_state_for_slot_excluding_authoritative(slot, excluded),
            "indexed scan must match the authoritative full scan"
        );
    }
    assert_eq!(mgr.first_login_state_for_slot_excluding(slot, &h1), None);
    assert_eq!(mgr.first_login_state_for_slot_excluding(slot, &idle[0]), Some(LoginState::User));
    assert_eq!(
        mgr.first_login_state_for_slot_excluding(other_slot, &idle[0]),
        Some(LoginState::So)
    );
}

/// Poll `condition` until true or `deadline_ms` elapses (condition-based
/// wait: no fixed sleeps, generous CI margins).
async fn poll_until_ms(condition: impl Fn() -> bool, deadline_ms: u64, what: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(deadline_ms);
    while !condition() {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Q01-P1: cancelling the transient-carrier logout mid-`C_Logout` must not
/// orphan the carrier session — the close still runs to native completion
/// and no stray session is left behind.
#[tokio::test]
async fn q01_carrier_cancel_mid_logout_leaves_no_stray_session() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};

    let mock = Arc::new(MockBackend::default_test());
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = mock.clone();
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let slot = BackendSlotId(CkSlotId(0));

    // Wedge the carrier logout; cancel the helper while it is in flight.
    mock.set_logout_delay(std::time::Duration::from_millis(300));
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        mgr.backend_logout_if_last_holder_out_inner(
            &backend,
            slot,
            None,
            LoginState::User,
            std::time::Duration::from_secs(30),
        ),
    )
    .await;
    assert!(cancelled.is_err(), "setup: the carrier logout must still be in flight");
    mock.clear_logout_delay();

    // The carrier open provably executed (monotonic log — no race with
    // the orphan window), so a zero count below proves cleanup, not
    // a never-opened carrier.
    poll_until_ms(|| mock.open_session_flags_log().len() == 1, 5000, "carrier open to run").await;
    poll_until_ms(|| mock.open_session_count() == 0, 5000, "late carrier close to land").await;
    assert!(
        mgr.unresolved_carrier_cleanups().is_empty(),
        "a completed late close resolves itself; nothing stays unresolved"
    );
}

/// Q01-P1: when the carrier open times out, the late successful open must
/// still flow through logout+close inside completion ownership — the native
/// handle is never dropped unmapped.
#[tokio::test]
async fn q01_carrier_open_timeout_completes_cleanup_late() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};

    let mock = Arc::new(MockBackend::default_test());
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = mock.clone();
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let slot = BackendSlotId(CkSlotId(0));

    mock.set_open_session_delay(std::time::Duration::from_millis(300));
    let released = mgr
        .backend_logout_if_last_holder_out_inner(
            &backend,
            slot,
            None,
            LoginState::User,
            std::time::Duration::from_millis(50),
        )
        .await;
    assert!(!released, "a timed-out carrier reports unreleased");
    mock.clear_open_session_delay();

    // The wedged open provably executed late (monotonic log), so a zero
    // count below proves completion-owned cleanup of the late handle.
    poll_until_ms(|| mock.open_session_flags_log().len() == 1, 5000, "late carrier open to run")
        .await;
    poll_until_ms(|| mock.open_session_count() == 0, 5000, "late carrier open to clean up").await;
    assert!(
        mgr.unresolved_carrier_cleanups().is_empty(),
        "a completed late sequence resolves itself; nothing stays unresolved"
    );
}

/// Q01-P1: a carrier whose close fails reports the logout honestly and
/// records the stray session as unresolved cleanup instead of only warning.
#[tokio::test]
async fn q01_carrier_close_failure_records_unresolved_cleanup() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};

    let mock = Arc::new(MockBackend::default_test());
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = mock.clone();
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let slot = BackendSlotId(CkSlotId(0));

    // Native login with no context-manager holder/carrier in play (driven
    // directly on the mock, invisible to the helper's scans).
    let setup = mock
        .open_session(CkSlotId(0), CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION)
        .unwrap();
    mock.login(setup, CkUserType::User, None).unwrap();

    mock.inject_close_error(CkRv::FUNCTION_FAILED);
    let released = mgr
        .backend_logout_if_last_holder_out_inner(
            &backend,
            slot,
            None,
            LoginState::User,
            std::time::Duration::from_secs(30),
        )
        .await;
    mock.clear_close_error();
    assert!(released, "the backend logout succeeded; the close failure must not poison it");

    let unresolved = mgr.unresolved_carrier_cleanups();
    assert_eq!(unresolved.len(), 1, "the stray carrier session must be recorded");
    assert_eq!(unresolved[0].slot, slot);
    assert_eq!(unresolved[0].rv, Some(CkRv::FUNCTION_FAILED));
    assert_ne!(unresolved[0].session, setup.0, "the record names the carrier, not setup state");
    assert_eq!(
        mock.open_session_count(),
        2,
        "honest residual: the stray session stays open AND recorded"
    );
}

/// F3: a carrier whose close unwinds (backend panic) still records the
/// stray session as unresolved cleanup instead of losing the record past
/// the ledger push.
#[tokio::test]
async fn q01_carrier_close_panic_records_unresolved_cleanup() {
    use pkcs11_proxy_ng_backend::mock::MockMessageLifecycleAction;
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};

    let mock = Arc::new(MockBackend::default_test());
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = mock.clone();
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let slot = BackendSlotId(CkSlotId(0));

    // Native login with no context-manager holder/carrier in play (driven
    // directly on the mock, invisible to the helper's scans).
    let setup = mock
        .open_session(CkSlotId(0), CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION)
        .unwrap();
    mock.login(setup, CkUserType::User, None).unwrap();

    // One-shot panic consumed by the carrier close only (`logout_impl`
    // does not consult the lifecycle action): the panic fires after the
    // logout succeeded.
    mock.set_next_message_lifecycle_action(MockMessageLifecycleAction::Panic);
    let released = mgr
        .backend_logout_if_last_holder_out_inner(
            &backend,
            slot,
            None,
            LoginState::User,
            std::time::Duration::from_secs(30),
        )
        .await;
    assert!(!released, "a panicking carrier reports unreleased");
    let unresolved = mgr.unresolved_carrier_cleanups();
    assert_eq!(unresolved.len(), 1, "the unwind must still record the stray carrier");
    assert_eq!(unresolved[0].slot, slot);
    assert_eq!(unresolved[0].rv, None, "no provider RV exists on unwind; none must be invented");
    assert_ne!(unresolved[0].session, setup.0, "the record names the carrier, not setup state");
    assert_eq!(
        mock.open_session_count(),
        2,
        "honest residual: the stray session stays open AND recorded"
    );
}

/// Q01-P1: a carrier releasing an SO login opens a read-write session —
/// PKCS#11 defines no "R/O SO Functions" state, so a read-only carrier
/// open while the SO is logged in is not portable.
#[tokio::test]
async fn q01_carrier_opens_rw_session_for_so_login() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};

    let mock = Arc::new(MockBackend::default_test());
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = mock.clone();
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let slot = BackendSlotId(CkSlotId(0));

    mgr.backend_logout_if_last_holder_out_inner(
        &backend,
        slot,
        None,
        LoginState::So,
        std::time::Duration::from_secs(30),
    )
    .await;
    let flags = mock.open_session_flags_log();
    assert_eq!(flags.len(), 1, "the carrier opens exactly one session");
    assert!(flags[0].is_rw(), "an SO-releasing carrier must open read-write, got {:?}", flags[0]);
}

/// Q01-P1 pin: a carrier releasing a User login keeps the established
/// read-only open.
#[tokio::test]
async fn q01_carrier_opens_ro_session_for_user_login() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};

    let mock = Arc::new(MockBackend::default_test());
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = mock.clone();
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let slot = BackendSlotId(CkSlotId(0));

    mgr.backend_logout_if_last_holder_out_inner(
        &backend,
        slot,
        None,
        LoginState::User,
        std::time::Duration::from_secs(30),
    )
    .await;
    let flags = mock.open_session_flags_log();
    assert_eq!(flags.len(), 1, "the carrier opens exactly one session");
    assert!(!flags[0].is_rw(), "a User-releasing carrier stays read-only, got {:?}", flags[0]);
}

/// Q01-P1: slot-login serialization survives caller timeout — the lock is
/// held through actual native completion so a late carrier logout cannot
/// steal a login minted after the timeout.
#[tokio::test]
async fn q01_carrier_holds_slot_serialization_through_native_completion() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};

    let mock = Arc::new(MockBackend::default_test());
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = mock.clone();
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let slot = BackendSlotId(CkSlotId(0));

    mock.set_logout_delay(std::time::Duration::from_millis(500));
    let released = mgr
        .backend_logout_if_last_holder_out_inner(
            &backend,
            slot,
            None,
            LoginState::User,
            std::time::Duration::from_millis(100),
        )
        .await;
    assert!(!released, "a timed-out carrier reports unreleased");
    assert!(
        mgr.slot_login_lock(slot).try_lock_owned().is_err(),
        "serialization must survive the caller timeout until native completion"
    );
    mock.clear_logout_delay();

    poll_until_ms(
        || mgr.slot_login_lock(slot).try_lock_owned().is_ok(),
        5000,
        "slot serialization to release after native completion",
    )
    .await;
    poll_until_ms(|| mock.open_session_count() == 0, 5000, "late carrier close to land").await;
}

// --- Q18 (SEC-H2): atomic context guardrail ---

/// Q18 (SEC-H2): an expired sessionless holder at cap1 is reclaimed by the
/// admission path itself, and the racing creators mint exactly one
/// replacement — the expired holder is gone, every loser answers the
/// existing `HOST_MEMORY` refusal, and no capacity leaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn q18_sessionless_expiry_releases_capacity_for_racing_admission() {
    const TASKS: usize = 32;
    const ROUNDS: usize = 50;
    // Q18 fix-1 (review F1): replacements get a LONG (60s) lease while ONLY
    // the seed is backdated past it (61s old). A contender delayed past the
    // old 20ms lease can therefore never legally reclaim the fresh
    // replacement and mint a second winner. Direct map access (not
    // `get_context`, which would touch the lease and un-expire the seed).
    let mut rounds = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(60), 1));
        let expired = mgr.create_context(None).await.unwrap();
        let aged = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(61))
            .expect("Q18: host monotonic clock must predate the test by >61s");
        mgr.contexts.get_mut(&expired).expect("Q18: fresh seed must be present").last_active = aged;
        rounds.push((mgr, expired));
    }
    for (mgr, expired) in &rounds {
        let barrier = Arc::new(tokio::sync::Barrier::new(TASKS));
        let mut handles = Vec::with_capacity(TASKS);
        for _ in 0..TASKS {
            let mgr = Arc::clone(mgr);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                mgr.create_context(None).await
            }));
        }
        let mut oks = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(id) => {
                    assert_ne!(
                        id, *expired,
                        "Q18: the winner must be a fresh context, not the expired holder"
                    );
                    oks += 1;
                }
                Err(rv) => assert_eq!(
                    rv,
                    CkRv::HOST_MEMORY,
                    "Q18: raced losers must answer the existing refusal RV"
                ),
            }
        }
        assert_eq!(oks, 1, "Q18: the expired slot must admit exactly one racing creator");
        assert_eq!(mgr.context_count(), 1, "Q18: no over-admission past cap1");
        assert!(
            mgr.context_ids().iter().all(|id| id != expired),
            "Q18: the expired sessionless holder must be reclaimed by admission"
        );
    }
}

/// Q18 fix-1 (review F1): one contender is deliberately delayed 200ms past
/// barrier release — 10x the old 20ms replacement lease — and must still
/// lose. The replacement it arrives behind holds a 60s lease, so the delay
/// cannot legally reclaim it into a second winner. Regression test: under
/// the old fixture this fails with exactly two winners
/// (`fix1-red-delayed-old-fixture.log`).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn q18_expiry_delayed_contender_cannot_reclaim_fresh_replacement() {
    const TASKS: usize = 32;
    const ROUNDS: usize = 5;
    // Same corrected fixture as the main expiry race: 60s lease, ONLY the
    // seed backdated past it (61s old); no sleep needed.
    let mut rounds = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(60), 1));
        let expired = mgr.create_context(None).await.unwrap();
        let aged = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(61))
            .expect("Q18: host monotonic clock must predate the test by >61s");
        mgr.contexts.get_mut(&expired).expect("Q18: fresh seed must be present").last_active = aged;
        rounds.push((mgr, expired));
    }
    for (mgr, expired) in &rounds {
        let barrier = Arc::new(tokio::sync::Barrier::new(TASKS));
        let mut handles = Vec::with_capacity(TASKS);
        for i in 0..TASKS {
            let mgr = Arc::clone(mgr);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                if i == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                mgr.create_context(None).await
            }));
        }
        let mut oks = 0;
        for handle in handles {
            match handle.await.unwrap() {
                Ok(id) => {
                    assert_ne!(
                        id, *expired,
                        "Q18: the winner must be a fresh context, not the expired holder"
                    );
                    oks += 1;
                }
                Err(rv) => assert_eq!(
                    rv,
                    CkRv::HOST_MEMORY,
                    "Q18: raced losers must answer the existing refusal RV"
                ),
            }
        }
        assert_eq!(oks, 1, "Q18: the expired slot must admit exactly one racing creator");
        assert_eq!(mgr.context_count(), 1, "Q18: no over-admission past cap1");
        assert!(
            mgr.context_ids().iter().all(|id| id != expired),
            "Q18: the expired sessionless holder must be reclaimed by admission"
        );
    }
}

/// Q18 (SEC-H2): a reservation dropped without insertion — the
/// construction-failure path — releases its slot; a later admission wins it.
#[tokio::test]
async fn q18_dropped_reservation_permits_later_admission() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let reservation = mgr.try_reserve_context();
    assert!(reservation.is_some(), "Q18: the first reservation at cap1 must succeed");
    assert!(
        mgr.try_reserve_context().is_none(),
        "Q18: an outstanding reservation must count against the cap"
    );
    drop(reservation); // simulate construction failure between reserve and insert
    let id =
        mgr.create_context(None).await.expect("Q18: the released slot must admit a later context");
    assert_eq!(mgr.context_count(), 1);
    assert_eq!(mgr.context_ids(), vec![id]);
}

/// Q18 (SEC-H2): cancelling a task parked while holding a reservation
/// releases its slot; a later admission wins it.
#[tokio::test]
async fn q18_cancelled_reservation_permits_later_admission() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 1));
    let (reserved_tx, reserved_rx) = tokio::sync::oneshot::channel::<()>();
    let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let holder_mgr = Arc::clone(&mgr);
    let holder = tokio::spawn(async move {
        let _reservation = holder_mgr.try_reserve_context().expect("holder reserves first");
        let _ = reserved_tx.send(());
        let _ = hold_rx.await; // parked until cancelled
    });
    reserved_rx.await.expect("Q18: the holder must reserve before cancellation");
    assert!(
        mgr.try_reserve_context().is_none(),
        "Q18: the held reservation must count against the cap"
    );
    holder.abort();
    let err = holder.await.expect_err("Q18: the aborted holder must not complete");
    assert!(err.is_cancelled());
    mgr.create_context(None).await.expect("Q18: the cancelled slot must admit a later context");
    assert_eq!(mgr.context_count(), 1);
}

// --- Same-identity orphan replacement at the admission cap ---
//
// `create_context_replacing_idle_same_identity` is the Initialize-path
// sibling of `create_context`: at cap, after the sessionless-expired
// reclaim, it may atomically replace ONE idle context owned by the SAME
// identity (returning it for caller teardown). Different identities and
// busy contexts keep the plain HOST_MEMORY refusal, and `create_context`
// itself is unchanged.

/// (a) Under cap the sibling admits normally and replaces nothing; at
/// cap 1 it replaces the idle same-identity holder and returns it (with
/// its backend sessions still recorded) for the caller's teardown.
#[tokio::test]
async fn replacing_admission_replaces_idle_same_identity_at_cap() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let (first, replaced) = mgr
        .create_context_replacing_idle_same_identity(Some("uid=1000".into()))
        .await
        .expect("first admission under cap");
    assert!(replaced.is_none(), "under-cap admission must replace nothing");

    // The holder has live work recorded (a backend session): replacement
    // is about idleness (no in-flight op), not about being sessionless —
    // the returned context carries the session so the caller can close it.
    mgr.get_context(&first, |ctx| {
        ctx.register_session(
            BackendHandle(777),
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
        );
    })
    .await;

    let (second, replaced) = mgr
        .create_context_replacing_idle_same_identity(Some("uid=1000".into()))
        .await
        .expect("same-identity admission at cap must replace the idle holder");
    let replaced = replaced.expect("the idle same-identity holder must be returned for teardown");
    assert_eq!(replaced.id, first);
    assert!(
        replaced.session_handles.backend_handles().any(|b| b == BackendHandle(777)),
        "the returned orphan still records its backend session for teardown"
    );
    assert_ne!(second, first);
    assert_eq!(mgr.context_count(), 1, "replacement must not exceed the cap");
    assert!(mgr.get_context(&first, |_| ()).await.is_none());
    assert!(mgr.get_context(&second, |_| ()).await.is_some());
    assert_eq!(mgr.total_contexts_removed(), 1);
    assert_eq!(mgr.total_contexts_created(), 2);
}

/// (b) At cap 1 a DIFFERENT identity (and an absent identity) is refused
/// HOST_MEMORY; the holder stays intact. Plain `create_context` never
/// replaces, even for the same identity.
#[tokio::test]
async fn replacing_admission_refuses_different_identity_at_cap() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let holder = mgr.create_context(Some("uid=1000".into())).await.unwrap();

    let err = mgr
        .create_context_replacing_idle_same_identity(Some("uid=2000".into()))
        .await
        .map(|(id, _)| id)
        .expect_err("a different identity at cap must be refused");
    assert_eq!(err, CkRv::HOST_MEMORY);
    let err = mgr
        .create_context_replacing_idle_same_identity(None)
        .await
        .map(|(id, _)| id)
        .expect_err("an absent identity never replaces");
    assert_eq!(err, CkRv::HOST_MEMORY);
    let err = mgr
        .create_context(Some("uid=1000".into()))
        .await
        .expect_err("plain create_context must not gain replacement behavior");
    assert_eq!(err, CkRv::HOST_MEMORY);

    assert_eq!(mgr.context_count(), 1);
    assert!(mgr.get_context(&holder, |_| ()).await.is_some(), "the holder must stay intact");
    assert_eq!(mgr.total_contexts_removed(), 0);
}

/// (c) At cap 1 a same-identity holder with a foreign in-flight operation
/// is NOT replaced (refused, intact); once the op drains the same
/// admission replaces it (no latch).
#[tokio::test]
async fn replacing_admission_never_replaces_busy_same_identity() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 1));
    let holder = mgr.create_context(Some("uid=1000".into())).await.unwrap();
    let foreign_guard = mgr.begin_operation(&holder).expect("context exists");

    let err = mgr
        .create_context_replacing_idle_same_identity(Some("uid=1000".into()))
        .await
        .map(|(id, _)| id)
        .expect_err("a busy same-identity context must never be replaced");
    assert_eq!(err, CkRv::HOST_MEMORY);
    assert_eq!(mgr.context_count(), 1);
    assert!(
        mgr.get_context(&holder, |_| ()).await.is_some(),
        "the busy context must remain intact"
    );
    assert_eq!(mgr.total_contexts_removed(), 0);

    drop(foreign_guard);
    let (second, replaced) = mgr
        .create_context_replacing_idle_same_identity(Some("uid=1000".into()))
        .await
        .expect("once idle, the same admission replaces");
    assert_eq!(replaced.expect("idle holder returned").id, holder);
    assert!(mgr.get_context(&second, |_| ()).await.is_some());
    assert_eq!(mgr.context_count(), 1);
}

// --- Transport-aware liveness (connection state) ---
//
// A context bound to a connection is transport-dead when that
// connection's state is closed or dropped. A transport-dead context
// gets its lease to reconnect (clients reconnect on their next call);
// past it, open sessions no longer protect it. Admission replacement
// needs no wait: it requires transport-dead OR the same live
// connection — a different live connection of the same (e.g.
// unauthenticated) identity must never be replaced.

fn live_connection(mgr: &ContextManager, peer: &str) -> Arc<ConnectionState> {
    // Register returns the group for the key (joining an existing
    // same-key group), which is the state callers must hold.
    mgr.connection_registry().register(peer.to_string(), ConnectionState::new())
}

/// A signing service can create and destroy an object per request for months
/// in one session, so what is remembered per destroyed object must not pile up.
#[tokio::test]
async fn destroyed_objects_leave_no_bookkeeping() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let ctx = mgr.create_context(None).await.unwrap();
    let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
    let session =
        mgr.get_context(&ctx, |c| c.register_session(BackendHandle(1), slot)).await.unwrap();
    for number in 0..100 {
        let backend = BackendHandle(1000 + number);
        mgr.get_context(&ctx, |c| {
            let object = c.map_test_object(backend);
            c.record_session_object(session, object);
        })
        .await
        .unwrap();
        mgr.evict_backend_object_everywhere(BackendObject { slot, handle: backend });
    }
    mgr.get_context(&ctx, |c| {
        assert_eq!(c.session_objects.values().map(|objects| objects.len()).sum::<usize>(), 0);
        assert_eq!(c.object_handles.backend_handles().count(), 0);
    })
    .await
    .unwrap();
}

fn start_destroy(
    mgr: &Arc<ContextManager>,
    client: &ClientContextId,
    handle: VirtualHandle,
    object: BackendHandle,
) -> ObjectDestroy {
    match mgr.begin_object_destroy(client, handle, object) {
        ObjectDestroyStart::Started(destroy) => destroy,
        ObjectDestroyStart::Busy(_) => panic!("busy"),
        ObjectDestroyStart::Stale => panic!("stale"),
    }
}

async fn resolve_object(
    mgr: &ContextManager,
    client: &ClientContextId,
    handle: VirtualHandle,
) -> Option<BackendHandle> {
    mgr.get_context(client, |c| c.mapped_handle(handle)).await.unwrap()
}

async fn open_test_session(
    mgr: &ContextManager,
    client: &ClientContextId,
    handle: u64,
    slot: u64,
) -> VirtualHandle {
    let slot = BackendSlotId(CkSlotId(slot));
    mgr.get_context(client, |c| c.register_session(BackendHandle(handle), slot)).await.unwrap()
}

/// NSS counts objects from 1 in each slot, so the same number in two slots means
/// two objects.
#[tokio::test]
async fn an_object_is_known_by_its_slot_and_number() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let client = mgr.create_context(None).await.unwrap();
    let other = mgr.create_context(None).await.unwrap();
    let number = BackendHandle(1);
    let first_slot = open_test_session(&mgr, &client, 1, 1).await;
    let second_slot = open_test_session(&mgr, &client, 2, 2).await;
    let others = open_test_session(&mgr, &other, 3, 2).await;

    let (first, second) = mgr
        .get_context(&client, |c| {
            let first = c.register_object(first_slot, number);
            assert_eq!(c.known_object(second_slot, number), None, "not seen in this slot yet");
            let second = c.register_object(second_slot, number);
            assert_ne!(first, second);
            assert_eq!(c.known_object(first_slot, number), Some(first));
            assert_eq!(c.known_object(second_slot, number), Some(second));
            assert_eq!(c.object_in_session(first_slot, first), Some(number));
            assert_eq!(c.object_in_session(second_slot, second), Some(number));
            assert_eq!(c.object_in_session(second_slot, first), None, "of another slot");
            (first, second)
        })
        .await
        .unwrap();
    let shared = mgr.get_context(&other, |c| c.register_object(others, number)).await.unwrap();

    start_destroy(&mgr, &client, first, number).succeeded(|| false);
    assert_eq!(resolve_object(&mgr, &client, first).await, None);
    assert_eq!(resolve_object(&mgr, &client, second).await, Some(number));
    assert_eq!(resolve_object(&mgr, &other, shared).await, Some(number));

    start_destroy(&mgr, &client, second, number).succeeded(|| false);
    assert_eq!(resolve_object(&mgr, &client, second).await, None);
    assert_eq!(resolve_object(&mgr, &other, shared).await, None, "the same object");
}

/// Closing a session ends its slot binding. An object that a call on it still
/// returns gets a handle of its own, which reaches nothing.
#[tokio::test]
async fn an_object_of_a_closed_session_gets_a_dead_handle() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let client = mgr.create_context(None).await.unwrap();
    let closed = open_test_session(&mgr, &client, 1, 1).await;
    let session = open_test_session(&mgr, &client, 2, 1).await;
    mgr.get_context(&client, |c| {
        let known = c.register_object(session, BackendHandle(1));
        c.remove_session(closed);
        let dead = c.register_object(closed, BackendHandle(2));
        assert!(dead.0 != 0 && dead != known);
        assert_eq!(c.object_in_session(session, dead), None);
    })
    .await
    .unwrap();
}

/// Destroys of one object take turns, and one that ends without success changes
/// no mapping.
#[tokio::test]
async fn object_destroys_take_turns() {
    let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
    let client = mgr.create_context(None).await.unwrap();
    let object = BackendHandle(7);
    let handle = mgr.get_context(&client, |c| c.map_test_object(object)).await.unwrap();

    let failed = start_destroy(&mgr, &client, handle, object);
    let ObjectDestroyStart::Busy(mut running) = mgr.begin_object_destroy(&client, handle, object)
    else {
        panic!("a second destroy must wait");
    };
    drop(failed);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), running.changed()).await;
    assert!(ended.expect("the waiting destroy must be woken").is_err());
    assert_eq!(resolve_object(&mgr, &client, handle).await, Some(object));

    start_destroy(&mgr, &client, handle, object).succeeded(|| false);
    assert!(mgr.destroys.lock().unwrap().is_empty());
    assert_eq!(resolve_object(&mgr, &client, handle).await, None);
    let again = mgr.begin_object_destroy(&client, handle, object);
    assert!(matches!(again, ObjectDestroyStart::Stale));
}

/// Which mapping survives when a creation returns the handle of an object that
/// another client is destroying.
#[tokio::test]
async fn object_destroy_keeps_only_a_mapping_that_is_surely_newer() {
    for (created_after_target, handle_in_use, kept) in [
        // The freed handle was reused.
        (true, true, true),
        // The new object itself was destroyed: found by the other client before
        // its creation was registered here, ...
        (false, true, false),
        (false, false, false),
        // ... or hit because the old one had vanished before.
        (true, false, false),
    ] {
        let mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
        let destroyer = mgr.create_context(None).await.unwrap();
        let creator = mgr.create_context(None).await.unwrap();
        let session = open_test_session(&mgr, &creator, 1, 0).await;
        let object = BackendHandle(7);
        let earlier = Moment::now();
        let target = mgr.get_context(&destroyer, |c| c.map_test_object(object)).await.unwrap();
        let started = if created_after_target { Moment::now() } else { earlier };

        let destroy = start_destroy(&mgr, &destroyer, target, object);
        mgr.note_object_minted(&creator, session, object, started);
        let created = mgr.get_context(&creator, |c| c.map_test_object(object)).await.unwrap();
        destroy.succeeded(|| handle_in_use);

        let case = (created_after_target, handle_in_use);
        let expected = kept.then_some(object);
        assert_eq!(resolve_object(&mgr, &creator, created).await, expected, "{case:?}");
        assert_eq!(resolve_object(&mgr, &destroyer, target).await, None, "{case:?}");
    }
}

/// End every lease now, without waiting for one. A context must have been idle
/// for longer than its lease, so wait for the clock to move: on some machines
/// two reads in a row return the same time.
fn expire_leases(mgr: &mut ContextManager) {
    mgr.lease_duration = std::time::Duration::ZERO;
    let start = std::time::Instant::now();
    while std::time::Instant::now() == start {
        std::thread::yield_now();
    }
}

/// A crashed client must not lock everyone else out for a whole lease: at
/// the cap, a disconnected idle context yields to any identity at once,
/// while a connected one still refuses (`HOST_MEMORY`).
#[tokio::test]
async fn replacing_admission_disconnected_context_yields_to_another_identity() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let state_a = live_connection(&mgr, "tcp:192.0.2.14:40001");
    let holder = mgr
        .create_context_with_connection(Some("CN=a".into()), Some(Arc::clone(&state_a)))
        .await
        .unwrap();
    mgr.get_context(&holder, |c| {
        c.register_session(BackendHandle(782), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;
    let state_b = live_connection(&mgr, "tcp:192.0.2.14:40002");
    let admit = || {
        mgr.create_context_replacing_idle_same_identity_on_connection(
            Some("CN=b".into()),
            Some(Arc::clone(&state_b)),
        )
    };
    assert_eq!(admit().await.map(|_| ()).unwrap_err(), CkRv::HOST_MEMORY);

    state_a.mark_closed();
    mgr.connection_registry().unregister("tcp:192.0.2.14:40001", &state_a);
    let (_, replaced) = admit().await.expect("a disconnected holder must yield");
    assert_eq!(replaced.expect("returned for teardown").id, holder);
    assert_eq!(mgr.context_count(), 1);
}

/// A session-holding context on a live connection is not reapable
/// before lifetime expiry. Once its connection is dead it keeps its
/// sessions for the lease, so a client can reconnect, and is then
/// reaped by `evict_expired` even though it holds sessions.
#[tokio::test]
async fn transport_dead_session_holding_context_reaped_by_evict_expired() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = Arc::clone(&mock) as _;
    let mut mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let state = live_connection(&mgr, "tcp:192.0.2.10:40001");
    let ctx = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&state)))
        .await
        .unwrap();
    mgr.get_context(&ctx, |c| {
        c.register_session(BackendHandle(777), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;

    // Live connection, young, session-holding: not reapable.
    let evicted = mgr.evict_expired(&backend).await;
    assert!(evicted.is_empty(), "live session-holding context must not be reaped: {evicted:?}");
    assert!(mgr.get_context(&ctx, |_| ()).await.is_some());

    // Connection dies (tracked-stream drop marks closed + unregisters).
    state.mark_closed();
    mgr.connection_registry().unregister("tcp:192.0.2.10:40001", &state);

    let evicted = mgr.evict_expired(&backend).await;
    assert!(
        evicted.is_empty(),
        "a lost connection must not cost the sessions at once: {evicted:?}"
    );
    assert!(mgr.get_context(&ctx, |_| ()).await.is_some());

    expire_leases(&mut mgr);
    let evicted = mgr.evict_expired(&backend).await;
    assert_eq!(evicted, vec![ctx.clone()], "transport-dead context past its lease must be reaped");
    assert!(mgr.get_context(&ctx, |_| ()).await.is_none());
}

/// Dropping every strong `ConnectionState` (no registry entry, no
/// tracked stream) also makes the context transport-dead via the
/// failed `Weak` upgrade.
#[tokio::test]
async fn transport_dropped_state_makes_session_holding_context_reapable() {
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = Arc::clone(&mock) as _;
    let mut mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let state = ConnectionState::new();
    let ctx = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(state))
        .await
        .unwrap();
    mgr.get_context(&ctx, |c| {
        c.register_session(BackendHandle(778), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;
    // `state` was moved into the call above; the only strong owners
    // were that Arc (now dropped after downgrade) — create a fresh
    // check: the Weak must no longer upgrade.
    expire_leases(&mut mgr);
    let evicted = mgr.evict_expired(&backend).await;
    assert_eq!(evicted, vec![ctx.clone()], "dropped-connection context must be reaped");
    assert!(mgr.get_context(&ctx, |_| ()).await.is_none());
}

/// At cap 1 a LIVE different connection of the same identity is never
/// replaced: HOST_MEMORY stands and the holder stays intact.
#[tokio::test]
async fn replacing_admission_live_different_connection_never_replaces() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let state_a = live_connection(&mgr, "tcp:192.0.2.11:40001");
    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(state_a))
        .await
        .unwrap();
    let state_b = live_connection(&mgr, "tcp:192.0.2.11:40002");

    let err = mgr
        .create_context_replacing_idle_same_identity_on_connection(
            Some("unauthenticated".into()),
            Some(state_b),
        )
        .await
        .map(|(id, _)| id)
        .expect_err("a different live connection must never be replaced");
    assert_eq!(err, CkRv::HOST_MEMORY);
    assert_eq!(mgr.context_count(), 1);
    assert!(mgr.get_context(&holder, |_| ()).await.is_some(), "live holder must stay intact");
    assert_eq!(mgr.total_contexts_removed(), 0);
}

/// A re-Initialize on the SAME live connection replaces its own idle
/// context at cap 1.
#[tokio::test]
async fn replacing_admission_same_connection_replaces() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let state_a = live_connection(&mgr, "tcp:192.0.2.12:40001");
    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&state_a)))
        .await
        .unwrap();

    let (second, replaced) = mgr
        .create_context_replacing_idle_same_identity_on_connection(
            Some("unauthenticated".into()),
            Some(state_a),
        )
        .await
        .expect("same-connection re-Initialize must replace");
    assert_eq!(replaced.expect("holder returned for teardown").id, holder);
    assert_ne!(second, holder);
    assert_eq!(mgr.context_count(), 1);
    assert!(mgr.get_context(&second, |_| ()).await.is_some());
}

/// CI scenario: the holder's connection is dead and a successor on a
/// NEW live connection (same unauthenticated identity) replaces it.
#[tokio::test]
async fn replacing_admission_dead_connection_successor_replaces() {
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let state_a = live_connection(&mgr, "tcp:192.0.2.13:40001");
    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&state_a)))
        .await
        .unwrap();
    mgr.get_context(&holder, |c| {
        c.register_session(BackendHandle(779), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;
    state_a.mark_closed();
    mgr.connection_registry().unregister("tcp:192.0.2.13:40001", &state_a);
    let state_b = live_connection(&mgr, "tcp:192.0.2.13:40002");

    let (second, replaced) = mgr
        .create_context_replacing_idle_same_identity_on_connection(
            Some("unauthenticated".into()),
            Some(state_b),
        )
        .await
        .expect("dead-connection successor must replace the orphan");
    let replaced = replaced.expect("orphan returned for teardown");
    assert_eq!(replaced.id, holder);
    assert!(
        replaced.session_handles.backend_handles().any(|b| b == BackendHandle(779)),
        "returned orphan carries its session for teardown"
    );
    assert_eq!(mgr.context_count(), 1);
    assert!(mgr.get_context(&second, |_| ()).await.is_some());
}

/// UDS per-process grouping: two connections from the same pid share
/// one group. Dropping one leaves the group (and its context) live —
/// a stranger on a different pid cannot replace it. Dropping both
/// makes the context transport-dead and replaceable by a successor.
#[tokio::test]
async fn uds_group_context_survives_one_of_two_connections_dropping() {
    use crate::server::connection_state::TrackedStream;
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let registry = mgr.connection_registry();
    let (_c1, s1) = tokio::io::duplex(64);
    let (_c2, s2) = tokio::io::duplex(64);
    let first = TrackedStream::new(s1, Arc::clone(&registry), Some("uds:pid=4242".into()));
    let group = first.connection_state();
    let second = TrackedStream::new(s2, Arc::clone(&registry), Some("uds:pid=4242".into()));
    assert!(Arc::ptr_eq(&group, &second.connection_state()), "same pid must share one group");

    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&group)))
        .await
        .unwrap();
    // Session-holding, so admission must go through replacement
    // (returning the orphan for teardown), not the sessionless
    // capacity reclaim.
    mgr.get_context(&holder, |c| {
        c.register_session(BackendHandle(780), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;

    // One of the process's two connections drops: group stays live.
    drop(first);
    assert!(!group.is_closed(), "group must stay live with one connection left");
    let dead = mgr.get_context(&holder, |c| c.is_transport_dead()).await.unwrap();
    assert!(!dead, "context must not be transport-dead while its process has a live connection");

    // A stranger (different pid, live) must not replace the live holder.
    let (_c3, s3) = tokio::io::duplex(64);
    let stranger_stream =
        TrackedStream::new(s3, Arc::clone(&registry), Some("uds:pid=9999".into()));
    let stranger = stranger_stream.connection_state();
    let err = mgr
        .create_context_replacing_idle_same_identity_on_connection(
            Some("unauthenticated".into()),
            Some(Arc::clone(&stranger)),
        )
        .await
        .map(|(id, _)| id)
        .expect_err("a different live process must never replace the live holder");
    assert_eq!(err, CkRv::HOST_MEMORY);
    assert!(mgr.get_context(&holder, |_| ()).await.is_some(), "live holder must stay intact");

    // Last connection of the owning process drops: now transport-dead.
    drop(second);
    assert!(group.is_closed(), "group must close at zero live connections");
    let dead = mgr.get_context(&holder, |c| c.is_transport_dead()).await.unwrap();
    assert!(dead, "context must be transport-dead once its process has no live connections");

    // The still-live stranger can now replace the orphan.
    let (successor, replaced) = mgr
        .create_context_replacing_idle_same_identity_on_connection(
            Some("unauthenticated".into()),
            Some(stranger),
        )
        .await
        .expect("dead-process successor must replace the orphan");
    let replaced = replaced.expect("orphan returned for teardown");
    assert_eq!(replaced.id, holder);
    assert!(
        replaced.session_handles.backend_handles().any(|b| b == BackendHandle(780)),
        "returned orphan carries its session for teardown"
    );
    assert_eq!(mgr.context_count(), 1);
    assert!(mgr.get_context(&successor, |_| ()).await.is_some());
    drop(stranger_stream);
}

/// Same process, second connection: after one of two same-pid
/// connections drops, a re-Initialize arriving on the surviving
/// connection (registry lookup for the pid yields the same group)
/// replaces its own idle context at cap 1.
#[tokio::test]
async fn uds_group_same_process_surviving_connection_replaces_own_idle() {
    use crate::server::connection_state::TrackedStream;
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 1);
    let registry = mgr.connection_registry();
    let (_c1, s1) = tokio::io::duplex(64);
    let (_c2, s2) = tokio::io::duplex(64);
    let first = TrackedStream::new(s1, Arc::clone(&registry), Some("uds:pid=5150".into()));
    let group = first.connection_state();
    let second = TrackedStream::new(s2, Arc::clone(&registry), Some("uds:pid=5150".into()));
    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&group)))
        .await
        .unwrap();
    drop(first);
    // Request side on the surviving connection resolves the same group.
    let resolved = registry.lookup("uds:pid=5150").expect("group must still be registered");
    assert!(Arc::ptr_eq(&resolved, &group));
    let (successor, replaced) = mgr
        .create_context_replacing_idle_same_identity_on_connection(
            Some("unauthenticated".into()),
            Some(resolved),
        )
        .await
        .expect("same-process re-Initialize on surviving connection must replace");
    assert_eq!(replaced.expect("own idle holder returned").id, holder);
    assert_eq!(mgr.context_count(), 1);
    assert!(mgr.get_context(&successor, |_| ()).await.is_some());
    drop(second);
}

/// Rebind-on-use set semantics: only a live `Some` connection is
/// ADDED to the binding set — `None` and closed states never add
/// and never strip a live entry — adding never evicts a still-live
/// older entry, and a live state added after every entry died
/// revives a transport-dead context (read back through the set).
#[tokio::test]
async fn rebind_only_live_some_adds_to_binding_set() {
    use crate::server::connection_state::ConnectionState;
    let mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let state_a = ConnectionState::new();
    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&state_a)))
        .await
        .unwrap();

    // None never adds or strips.
    mgr.rebind_context_connection(&holder, None);
    let same = mgr.get_context(&holder, |c| c.same_connection_as(Some(&state_a))).await.unwrap();
    assert!(same, "None rebind must leave the live binding set untouched");

    // A closed state never adds or strips.
    let closed = ConnectionState::new();
    closed.mark_closed();
    mgr.rebind_context_connection(&holder, Some(closed));
    let same = mgr.get_context(&holder, |c| c.same_connection_as(Some(&state_a))).await.unwrap();
    assert!(same, "closed rebind must leave the live binding set untouched");

    // A live successor is added alongside A: both match.
    let state_b = ConnectionState::new();
    mgr.rebind_context_connection(&holder, Some(Arc::clone(&state_b)));
    let (same_a, same_b, dead) = mgr
        .get_context(&holder, |c| {
            (
                c.same_connection_as(Some(&state_a)),
                c.same_connection_as(Some(&state_b)),
                c.is_transport_dead(),
            )
        })
        .await
        .unwrap();
    assert!(same_a && same_b && !dead, "live rebind must add B without evicting live A");

    // A dies: B still lives, so the context is not transport-dead.
    state_a.mark_closed();
    let dead = mgr.get_context(&holder, |c| c.is_transport_dead()).await.unwrap();
    assert!(!dead, "context must stay live on B after A closes");

    // B dies too: the bound set prunes to empty and is transport-dead.
    state_b.mark_closed();
    let dead = mgr.get_context(&holder, |c| c.is_transport_dead()).await.unwrap();
    assert!(dead, "context must be transport-dead once every bound connection closes");

    // A live successor added afterwards revives the context.
    let state_c = ConnectionState::new();
    mgr.rebind_context_connection(&holder, Some(Arc::clone(&state_c)));
    let (dead, same_c) = mgr
        .get_context(&holder, |c| (c.is_transport_dead(), c.same_connection_as(Some(&state_c))))
        .await
        .unwrap();
    assert!(!dead, "live rebind must revive the context");
    assert!(same_c, "context must read back the new binding");

    // Unknown contexts are a no-op (no panic, no creation).
    mgr.rebind_context_connection(&ClientContextId("missing".into()), Some(state_c));
    assert_eq!(mgr.context_count(), 1);
}

/// Set binding (Defect B): a context used from A then B keeps BOTH
/// live connections. Dropping A must not reap it while B lives;
/// dropping B (the last live entry) makes it transport-dead and
/// reapable.
#[tokio::test]
async fn rebind_set_used_from_a_then_b_drop_a_does_not_reap_drop_b_reaps() {
    use crate::server::connection_state::ConnectionState;
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = Arc::clone(&mock) as _;
    let mut mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let state_a = ConnectionState::new();
    let state_b = ConnectionState::new();
    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&state_a)))
        .await
        .unwrap();
    mgr.get_context(&holder, |c| {
        c.register_session(BackendHandle(781), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;

    // Used from B as well: the binding must retain both A and B.
    mgr.rebind_context_connection(&holder, Some(Arc::clone(&state_b)));
    // Dedup: rebinding B again must not affect liveness.
    mgr.rebind_context_connection(&holder, Some(Arc::clone(&state_b)));
    let (same_a, same_b, dead) = mgr
        .get_context(&holder, |c| {
            (
                c.same_connection_as(Some(&state_a)),
                c.same_connection_as(Some(&state_b)),
                c.is_transport_dead(),
            )
        })
        .await
        .unwrap();
    assert!(same_a, "set binding must retain A after use from B");
    assert!(same_b, "set binding must include B");
    assert!(!dead, "context with live A and B must not be transport-dead");

    // Drop A: B still lives, so eviction must not reap.
    state_a.mark_closed();
    drop(state_a);
    let evicted = mgr.evict_expired(&backend).await;
    assert!(evicted.is_empty(), "drop of A must not reap while B lives: {evicted:?}");
    assert!(mgr.get_context(&holder, |_| ()).await.is_some(), "context must survive drop of A");
    let dead = mgr.get_context(&holder, |c| c.is_transport_dead()).await.unwrap();
    assert!(!dead, "context must not be transport-dead while B lives");

    // Drop B: no live entry remains in a bound set, so it reaps
    // once the lease is over.
    state_b.mark_closed();
    expire_leases(&mut mgr);
    let evicted = mgr.evict_expired(&backend).await;
    assert_eq!(evicted, vec![holder.clone()], "drop of last live connection must reap");
    assert!(mgr.get_context(&holder, |_| ()).await.is_none());
}

/// Set binding (Defect B, order sensitivity): a late request from
/// the older channel A after the context was bound to the newer
/// channel B must not lose liveness when A then drops — B is
/// still live in the set.
#[tokio::test]
async fn rebind_set_late_older_rebind_does_not_lose_liveness_when_older_drops() {
    use crate::server::connection_state::ConnectionState;
    use pkcs11_proxy_ng_backend::{MockBackend, Pkcs11Backend};
    let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
    mock.initialize().unwrap();
    let backend: Arc<dyn Pkcs11Backend> = Arc::clone(&mock) as _;
    let mut mgr = ContextManager::new(std::time::Duration::from_secs(300), 0);
    let state_a = ConnectionState::new(); // older channel
    let state_b = ConnectionState::new(); // newer channel
    // Context is bound to the newer channel B first.
    let holder = mgr
        .create_context_with_connection(Some("unauthenticated".into()), Some(Arc::clone(&state_b)))
        .await
        .unwrap();
    mgr.get_context(&holder, |c| {
        c.register_session(BackendHandle(782), crate::server::slot_map::BackendSlotId(CkSlotId(0)));
    })
    .await;

    // A late request arrives on the older (still live) channel A.
    mgr.rebind_context_connection(&holder, Some(Arc::clone(&state_a)));
    let (same_a, same_b) = mgr
        .get_context(&holder, |c| {
            (c.same_connection_as(Some(&state_a)), c.same_connection_as(Some(&state_b)))
        })
        .await
        .unwrap();
    assert!(same_a, "set binding must include the late older channel");
    assert!(same_b, "late older rebind must not evict the newer channel from the set");

    // Older channel drops: newer B still lives.
    state_a.mark_closed();
    drop(state_a);
    let dead = mgr.get_context(&holder, |c| c.is_transport_dead()).await.unwrap();
    assert!(!dead, "context must not be transport-dead while newer B lives");
    let evicted = mgr.evict_expired(&backend).await;
    assert!(evicted.is_empty(), "evict must not reap while B lives: {evicted:?}");
    assert!(mgr.get_context(&holder, |_| ()).await.is_some());

    // Newer channel drops too: now transport-dead and reapable.
    state_b.mark_closed();
    let dead = mgr.get_context(&holder, |c| c.is_transport_dead()).await.unwrap();
    assert!(dead, "context must be transport-dead once every bound connection drops");
    expire_leases(&mut mgr);
    let evicted = mgr.evict_expired(&backend).await;
    assert_eq!(evicted, vec![holder.clone()]);
}

/// Peerless contract preserved under set semantics: a context that
/// was never bound is never transport-dead and matches a peerless
/// (`None`) counterpart, while a bound context whose set prunes to
/// empty IS transport-dead and matches nothing.
#[test]
fn peerless_never_dead_but_bound_empty_set_is_dead() {
    use crate::server::connection_state::ConnectionState;
    let peerless = LogicalClientInstance::new(None);
    assert!(!peerless.is_transport_dead(), "never-bound context must never be transport-dead");
    assert!(peerless.same_connection_as(None), "peerless must match a peerless counterpart");
    assert!(peerless.live_connection_state().is_none());

    let state = ConnectionState::new();
    let bound = LogicalClientInstance::new_with_connection(None, Some(Arc::clone(&state)));
    assert!(!bound.is_transport_dead());
    assert!(bound.same_connection_as(Some(&state)));
    state.mark_closed();
    assert!(bound.is_transport_dead(), "bound context with no live entry must be transport-dead");
    assert!(!bound.same_connection_as(None), "bound-dead context must not match peerless");
    assert!(!bound.same_connection_as(Some(&state)), "closed entry must not match");
    assert!(bound.live_connection_state().is_none());
}
