use super::connection_state::ConnectionRegistry;
pub use super::connection_state::{ConnectionState, tcp_peer_key};
use super::handle_map::{BackendHandle, BackendObject, HandleMap, Moment, VirtualHandle};
use super::slot_map::{BackendSlotId, SlotMap, VirtualSlotId};
use dashmap::DashMap;
use pkcs11_proxy_ng_proto::convert::message_params::MessageParameterShape;
use pkcs11_proxy_ng_types::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock, watch};
use uuid::Uuid;

/// Opaque context identifier (ADR-0002 §3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientContextId(pub String);

impl ClientContextId {
    pub fn generate() -> Self {
        Self(Uuid::new_v4().to_string())
    }
}

/// Per-context login state for a single token (ADR-0002 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoginState {
    Public,
    User,
    So,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MessageOperation {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
}

#[derive(Debug, Default)]
pub(crate) struct MessageOperationState {
    pub(crate) shape: Option<MessageParameterShape>,
}

/// Owns one message-operation state transition across the actual blocking
/// provider call.  The state is hidden while the transition is in flight.
/// Dropping before invocation restores it; dropping after invocation without
/// an explicit outcome (for example, provider panic) clears it fail-closed.
pub(crate) struct MessageOperationTransition {
    state: OwnedMutexGuard<MessageOperationState>,
    saved_shape: Option<MessageParameterShape>,
    started: bool,
    settled: bool,
}

impl MessageOperationTransition {
    pub(crate) fn begin(mut state: OwnedMutexGuard<MessageOperationState>) -> Self {
        let saved_shape = state.shape.take();
        Self { state, saved_shape, started: false, settled: false }
    }

    pub(crate) fn mark_started(&mut self) {
        self.started = true;
    }

    pub(crate) fn settle<T>(
        &mut self,
        result: &CkResult<T>,
        successful_shape: Option<MessageParameterShape>,
    ) {
        self.state.shape = match result {
            Ok(_) => successful_shape,
            Err(error) if *error == CkRv::DEVICE_ERROR => None,
            Err(_) => self.saved_shape,
        };
        self.settled = true;
    }

    pub(crate) fn settle_ambiguous(&mut self) {
        self.state.shape = None;
        self.settled = true;
    }
}

impl Drop for MessageOperationTransition {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.state.shape = if self.started { None } else { self.saved_shape };
    }
}

/// A `C_DestroyObject` whose provider call is in flight.
struct RunningDestroy {
    /// When the client that destroys the object got its handle.
    target_known: Moment,
    /// That client created the object, instead of finding it.
    target_created: bool,
    /// Another object was registered under the backend handle since.
    reused: bool,
    /// Closes when the destroy ends.
    ended: watch::Receiver<()>,
}

/// One `C_DestroyObject` from before its provider call until the mappings of the
/// object are evicted. A provider may reuse the handle at once, so an object
/// created in another call can be registered under it before this one returns.
///
/// It belongs in the closure that calls the provider: that runs to its end even
/// if the request times out or is cancelled. Dropping it without
/// [`Self::succeeded`] leaves all mappings as they are.
pub(crate) struct ObjectDestroy {
    manager: Arc<ContextManager>,
    object: BackendObject,
    _ended: watch::Sender<()>,
}

pub(crate) enum ObjectDestroyStart {
    Started(ObjectDestroy),
    /// Another destroy of the object is in flight. Wait until the channel
    /// closes, then resolve the handle again.
    Busy(watch::Receiver<()>),
    /// The client's handle does not name the object any more.
    Stale,
}

impl ObjectDestroy {
    /// The provider destroyed the object. `handle_in_use` tells whether it has
    /// an object under the same handle now.
    pub(crate) fn succeeded(self, handle_in_use: impl FnOnce() -> bool) {
        let reused = {
            let destroys = self.manager.lock_destroys();
            let reused = destroys.get(&self.object).is_some_and(|destroy| destroy.reused);
            if !reused {
                self.manager.evict_backend_object_everywhere(self.object);
            }
            reused
        };
        // The old mappings are gone already, unless the object had vanished
        // before and this destroy hit the new one.
        if reused && !handle_in_use() {
            self.manager.evict_backend_object_everywhere(self.object);
        }
        self.manager.revoke_authz_generation();
    }
}

impl Drop for ObjectDestroy {
    fn drop(&mut self) {
        self.manager.lock_destroys().remove(&self.object);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseSessionBeginError {
    ContextMissing,
    SessionMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseSessionCompletion {
    Terminal,
    Transient,
    Ambiguous,
}

/// Completion token for a suspended session close.  It is moved into the
/// blocking provider closure so timeout/cancellation of the async handler
/// cannot strand or prematurely reactivate the virtual handle.
pub(crate) struct CloseSessionTransition {
    manager: Arc<ContextManager>,
    context_id: ClientContextId,
    virtual_session: VirtualHandle,
    backend_handle: BackendHandle,
    _operation_guard: OperationGuard,
    started: bool,
    settled: bool,
}

impl CloseSessionTransition {
    pub(crate) fn backend_handle(&self) -> BackendHandle {
        self.backend_handle
    }

    pub(crate) fn mark_started(&mut self) {
        self.started = true;
    }

    pub(crate) fn settle(&mut self, result: &CkResult<()>) {
        let completion = match result {
            Ok(()) => CloseSessionCompletion::Terminal,
            Err(error)
                if *error == CkRv::SESSION_CLOSED || *error == CkRv::SESSION_HANDLE_INVALID =>
            {
                CloseSessionCompletion::Terminal
            }
            Err(error) if *error == CkRv::DEVICE_ERROR => CloseSessionCompletion::Ambiguous,
            Err(_) => CloseSessionCompletion::Transient,
        };
        self.manager.complete_close_session(
            &self.context_id,
            self.virtual_session,
            self.backend_handle,
            completion,
        );
        self.settled = true;
    }
}

impl Drop for CloseSessionTransition {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let completion = if self.started {
            CloseSessionCompletion::Ambiguous
        } else {
            CloseSessionCompletion::Transient
        };
        self.manager.complete_close_session(
            &self.context_id,
            self.virtual_session,
            self.backend_handle,
            completion,
        );
    }
}

/// Cached object metadata for the per-object / per-class authorization gate (G3).
///
/// Fetched in a single `C_GetAttributeValue` round-trip covering
/// `CKA_UNIQUE_ID`, `CKA_CLASS`, and `CKA_TOKEN`. Session objects
/// (`is_token = false`) are cached for the virtual handle's lifetime; token
/// objects are cached gated by the authz generation (W1-L13-18) so gated
/// reuse avoids a backend round-trip without stale-authz risk (the I2
/// never-cache rule it replaces; ADR-0012 §G3).
#[derive(Debug, Clone)]
pub struct ObjectMetadata {
    /// `CKA_UNIQUE_ID` bytes (ADR-0013: attribute values are secret-classified
    /// and fail closed). Wiping owner; cached copies wipe on eviction, and
    /// the derived `Debug` redacts via `SecretBytes`. `None` when the object has
    /// none, as with providers for PKCS#11 2.40.
    pub unique_id: Option<SecretBytes>,
    /// `None` when `CKA_CLASS` is absent or unparseable (M2: uid-only deployments must not
    /// fail on a missing class attribute). Class-confined gates treat `None` as fail-closed
    /// (deny); uid-only deployments ignore this field entirely.
    pub class: Option<CkObjectClass>,
    pub is_token: bool,
}

/// Taken before [`ObjectMetadata`] is read from the provider. A login that ends or
/// an object that is destroyed during the read makes the result unusable for later
/// calls.
#[derive(Debug, Clone, Copy)]
pub struct MetadataRead {
    started: Moment,
    generation: u64,
}

/// Raw per-attribute backend result stored by the session-scoped coalescer (R2).
///
/// Captures both the value bytes and the `CK_RV` so the coalescer can faithfully
/// replay the exact backend response — including attribute-level errors — without
/// a second backend round-trip.
#[derive(Debug, Clone)]
pub struct CachedAttr {
    /// Raw attribute value bytes as returned by the backend (may be empty on error).
    ///
    /// A wiping owner (ADR-0013 §2): attribute fields are polymorphic and
    /// vendor-defined types fail closed to secret, so even though the
    /// coalescer declines to cache known-secret types, whatever IS cached
    /// (including vendor-unknown values) wipes on eviction/session drop.
    pub value: SecretBytes,
    /// The raw `CK_RV` returned by the backend for this attribute.
    pub ck_rv: u64,
}

/// Token-object metadata tagged with the authz generation that fetched it
/// (W1-L13-18). Reusable only while `generation` equals the manager's
/// current generation; older entries are stale and must be re-fetched.
#[derive(Debug, Clone)]
pub struct GatedObjectMetadata {
    /// Daemon-wide authz generation at fetch time.
    pub generation: u64,
    /// The fetched metadata.
    pub meta: ObjectMetadata,
}

/// A logical client instance — the server-side PKCS#11 "application" (ADR-0002).
pub struct LogicalClientInstance {
    pub id: ClientContextId,
    pub last_active: Instant,
    pub session_handles: HandleMap, // virtual session → backend session
    pub session_slots: HashMap<VirtualHandle, BackendSlotId>, // session → slot ownership (ADR-0002 §7)
    /// Virtual object → backend object. [`Self::object_in_session`] resolves them.
    pub object_handles: HandleMap<BackendObject>,
    /// Per-virtual-object cached `ObjectMetadata` (G3). **Only session objects
    /// (`CKA_TOKEN=false`) are cached here** — their lifetime is tied to the
    /// owning session, so per-handle eviction suffices. Token objects live in
    /// [`LogicalClientInstance::token_object_metadata`], gated by the
    /// daemon-wide authz generation (W1-L13-18).
    ///
    /// Entries are evicted wherever `object_handles` entries are removed —
    /// on explicit `C_DestroyObject`, on session close (for session objects),
    /// and on context teardown — so a recycled virtual handle can never return
    /// stale metadata within one context.
    pub object_metadata: HashMap<VirtualHandle, ObjectMetadata>,
    /// Per-virtual-object cached token-object `ObjectMetadata` (W1-L13-18),
    /// each tagged with the authz generation that fetched it. An entry is
    /// reusable only while its generation is current; any daemon-wide object
    /// mutation (`C_DestroyObject`, `C_InitToken`) revokes the generation, so
    /// a cross-client backend handle recycling event cannot cause a stale
    /// authorization decision (the I2 never-cache rule, made generational).
    ///
    /// Evicted in the SAME removal hooks as `object_metadata` (per-handle
    /// removal on session close and on `C_DestroyObject`, plus full teardown).
    pub token_object_metadata: HashMap<VirtualHandle, GatedObjectMetadata>,
    /// Virtual object handles created as SESSION objects (CKA_TOKEN=false) in
    /// each virtual session. Evicted when that session closes so a recycled
    /// backend object number can never alias a stale handle (B2). Token objects
    /// are intentionally absent — their handles persist across the application's
    /// sessions.
    pub session_objects: HashMap<VirtualHandle, HashSet<VirtualHandle>>,
    /// Per-token login. Production mutations must sync the holder index
    /// via `note_login_acquired` / `note_login_released` (W1-L13-17).
    pub login_state: HashMap<BackendSlotId, LoginState>,
    /// Per-slot "presented a PIN, backend answered ALREADY" marker (D6(1)
    /// contended-login refinement). Set when this context's `C_Login` /
    /// `C_LoginUser` with a presented PIN is answered
    /// `USER_ALREADY_LOGGED_IN` / `USER_ANOTHER_ALREADY_LOGGED_IN`: the PIN
    /// is unverified, so NO `LoginState` is minted (D6(3) intact) and the
    /// holder index is untouched — but the backend reports the slot
    /// physically logged in, so the D6(1) mint/use gates forward this
    /// context's private operations (backend verdict authoritative)
    /// instead of refusing `USER_NOT_LOGGED_IN` without consulting it.
    /// Contexts that never presented credentials are still refused.
    /// Cleared on logout and on last-session-out, mirroring `login_state`;
    /// dies with the context on teardown/eviction (no holder-index entry —
    /// consulted only for the owning context, never cross-context).
    pub contended_slot_login: HashSet<BackendSlotId>,
    pub authenticated_identity: Option<String>, // bound at creation (ADR-0005 §4)
    /// Set of transport connection groups that have carried
    /// owner-checked requests for this context, starting with the
    /// group that carried its `Initialize` (same process on UDS,
    /// same connection on TCP), each as a `Weak` so the context
    /// never keeps a dead group alive. Resolved through the shared
    /// connection registry from the request extensions.
    /// `None` means never bound (tests/internal callers): never
    /// transport-dead. `Some` is a bound context even when every
    /// entry has since died and the set prunes to empty — that
    /// bound-but-empty state IS transport-dead. Interior-mutable so
    /// a successful request arriving on a NEW connection (client
    /// reconnect) can add that live connection (`rebind_connection`)
    /// without an exclusive context lock and without evicting any
    /// still-live older connection; readers (`is_transport_dead`,
    /// `same_connection_as`) prune dead entries and observe the
    /// current live set.
    pub connection_state: std::sync::RwLock<Option<Vec<Weak<ConnectionState>>>>,
    /// Last TCP peer IP seen opening a session on this context (W1-L7-02).
    /// Recorded only for unauthenticated contexts while the session quota
    /// is active, so [`ContextManager::session_count_for_principal`] can
    /// attribute live sessions to a peer-IP quota key. Last-wins; a
    /// context used from several IPs counts under each attributable key
    /// (conservative — see the counter).
    pub last_peer_ip: Option<std::net::IpAddr>,
    /// Virtual object handles minted by this context (via generate/wrap/create,
    /// NOT via find). Used by `gate_object_handle` to allow a principal to use
    /// keys it generated, even when its `objects` grant does not list the new
    /// object's `CKA_UNIQUE_ID` (which is backend-assigned and therefore
    /// unknown at configuration time).
    ///
    /// Entries are evicted in the SAME removal hooks that evict `object_metadata`
    /// (per-handle removal on session close and on `C_DestroyObject`, plus full
    /// teardown) so a recycled virtual handle cannot inherit created-status from
    /// a prior object.
    ///
    /// FIND results (`register_object_handles`) are intentionally NOT inserted
    /// here — only minting operations insert.
    pub created_objects: HashSet<VirtualHandle>,
    /// What was learned about the objects of a slot before this moment may describe
    /// other objects (see `forget_object_facts`).
    facts_expired: HashMap<BackendSlotId, Moment>,
    /// Template-declared `CKA_PRIVATE` bit per virtual object handle, recorded
    /// at mint time (create/copy/generate/derive/unwrap/encapsulate/decapsulate)
    /// for the D6(1) logical-login enforcement. `true` = known-private (refuse
    /// USE while logged out without a backend probe); `false` = known-public
    /// (proceed without a probe). ABSENT = unknown (find results and
    /// backend-minted mechanism-out handles, which carry no client template):
    /// logged-out USE probes `CKA_PRIVATE` from the backend once per operation.
    /// `CKA_PRIVATE` is immutable after creation, so a recorded bit never goes
    /// stale within the handle's lifetime.
    ///
    /// Entries are evicted in the SAME removal hooks as `object_metadata` and
    /// `created_objects` (per-handle removal on session close and on
    /// `C_DestroyObject`, plus full teardown) so a recycled virtual handle
    /// cannot inherit a stale privacy bit.
    pub object_private: HashMap<VirtualHandle, bool>,
    /// Session-scoped attribute result cache (R2 coalescer).
    ///
    /// Keys are `(virtual object handle, attribute type)`. Entries are evicted
    /// in the SAME hooks that evict `object_metadata` and `created_objects`
    /// (per-handle removal on session close and `C_DestroyObject`, plus full
    /// teardown) so a recycled virtual handle can never return stale cached
    /// attributes within one context. The map is always allocated; it is only
    /// populated when `resilience::coalesce_enabled()` is `true` (Task 2 wires
    /// the serving path).
    pub attr_cache: HashMap<(VirtualHandle, CkAttributeType), CachedAttr>,
    /// Count of backend operations currently in flight for this context.
    /// Eviction never reaps a context with `in_flight > 0`, so a single
    /// long backend call (DH/RSA keygen, slow-HSM op) is not evicted MID-CALL
    /// even when it outlasts the lease. `Arc` so an `OperationGuard` can hold
    /// and decrement it after the DashMap shard lock is released.
    pub in_flight: Arc<AtomicI64>,
    /// Per-virtual-session message-operation serialization/state. The owned
    /// Tokio guard can travel into a blocking backend closure, so timeout of
    /// the gRPC future cannot release this state while the provider still runs.
    pub(crate) message_operations:
        HashMap<(VirtualHandle, MessageOperation), Arc<Mutex<MessageOperationState>>>,
}

impl LogicalClientInstance {
    pub fn new(identity: Option<String>) -> Self {
        Self::new_with_connection(identity, None)
    }

    /// Create a context bound to the connection that carried its
    /// `Initialize` (stored as a singleton set of one `Weak`;
    /// `None` = never bound, never transport-dead).
    pub fn new_with_connection(
        identity: Option<String>,
        connection: Option<Arc<ConnectionState>>,
    ) -> Self {
        let now = Instant::now();
        Self {
            id: ClientContextId::generate(),
            last_active: now,
            session_handles: HandleMap::new(),
            session_slots: HashMap::new(),
            object_handles: HandleMap::new(),
            object_metadata: HashMap::new(),
            token_object_metadata: HashMap::new(),
            session_objects: HashMap::new(),
            created_objects: HashSet::new(),
            facts_expired: HashMap::new(),
            object_private: HashMap::new(),
            attr_cache: HashMap::new(),
            login_state: HashMap::new(),
            contended_slot_login: HashSet::new(),
            authenticated_identity: identity,
            connection_state: std::sync::RwLock::new(
                connection.as_ref().map(|state| vec![Arc::downgrade(state)]),
            ),
            last_peer_ip: None,
            in_flight: Arc::new(AtomicI64::new(0)),
            message_operations: HashMap::new(),
        }
    }

    /// Prune dead entries from the binding set and return the live
    /// states cloned out from under the lock, together with whether
    /// the context was ever bound. `None` (never bound) yields
    /// `(false, [])`; a bound context whose entries all died yields
    /// `(true, [])`. An entry is dead when its `Weak` no longer
    /// upgrades or its group is closed.
    fn live_connection_bindings(&self) -> (bool, Vec<Arc<ConnectionState>>) {
        let mut binding =
            self.connection_state.write().unwrap_or_else(|poison| poison.into_inner());
        let Some(entries) = binding.as_mut() else {
            return (false, Vec::new());
        };
        entries.retain(|weak| weak.upgrade().is_some_and(|state| !state.is_closed()));
        let live = entries.iter().filter_map(Weak::upgrade).collect();
        (true, live)
    }

    /// Add `connection` to this context's binding set (rebind-on-use
    /// after a client reconnect). Only a LIVE `Some` state is added;
    /// `None` or a closed state never adds (a peerless or dying
    /// request must not strip a live binding, nor resurrect a dead
    /// one onto a closed group). Adding never evicts another live
    /// entry — an older channel that is still live stays in the set
    /// alongside a newer one, so whichever drops first cannot make
    /// the context transport-dead while the other still lives.
    /// Duplicate live entries are deduplicated by `Arc` identity.
    pub fn rebind_connection(&self, connection: Option<Arc<ConnectionState>>) {
        let Some(state) = connection.filter(|state| !state.is_closed()) else {
            return;
        };
        let mut binding =
            self.connection_state.write().unwrap_or_else(|poison| poison.into_inner());
        match binding.as_mut() {
            None => *binding = Some(vec![Arc::downgrade(&state)]),
            Some(entries) => {
                entries.retain(|weak| weak.upgrade().is_some_and(|s| !s.is_closed()));
                if !entries.iter().filter_map(Weak::upgrade).any(|live| Arc::ptr_eq(&live, &state))
                {
                    entries.push(Arc::downgrade(&state));
                }
            }
        }
    }

    /// Transport-dead: no live entry remains in the binding set
    /// (every bound group's state is closed — for UDS, the owning
    /// process has no live connections left — or has been dropped
    /// entirely). Never-bound contexts (`None` at construction:
    /// tests/internal callers) are never transport-dead; a bound
    /// context whose set prunes to empty IS transport-dead.
    pub fn is_transport_dead(&self) -> bool {
        let (ever_bound, live) = self.live_connection_bindings();
        ever_bound && live.is_empty()
    }

    /// A live connection state for this context, when bound and at
    /// least one entry is still alive.
    pub fn live_connection_state(&self) -> Option<Arc<ConnectionState>> {
        self.live_connection_bindings().1.into_iter().next()
    }

    /// Whether this context lives in the same live connection group
    /// as `other` (the group carrying a new `Initialize`): the same
    /// process on UDS, the same connection on TCP — group identity
    /// is `Arc` identity, shared by every connection in the group.
    /// Matches when ANY live entry in the set is that group. Two
    /// connectionless endpoints count as the same (the legacy/test
    /// path both replacement tests and peerless callers use); a
    /// never-bound context never matches a live group, and a bound
    /// context never matches a peerless endpoint.
    pub fn same_connection_as(&self, other: Option<&Arc<ConnectionState>>) -> bool {
        let (ever_bound, live) = self.live_connection_bindings();
        match other {
            None => !ever_bound,
            Some(other) => !other.is_closed() && live.iter().any(|state| Arc::ptr_eq(state, other)),
        }
    }

    pub fn touch(&mut self) {
        self.last_active = Instant::now();
    }

    /// Register a session with its owning slot (ADR-0002 §7).
    pub fn register_session(
        &mut self,
        backend: BackendHandle,
        slot: BackendSlotId,
    ) -> VirtualHandle {
        let virt = self.session_handles.insert(backend);
        self.session_slots.insert(virt, slot);
        virt
    }

    /// The backend handle of `object`, for use in `session`. `None` if the object
    /// is unknown, or belongs to another slot: there the number can name an
    /// object that this client has nothing to do with.
    pub fn object_in_session(
        &self,
        session: VirtualHandle,
        object: VirtualHandle,
    ) -> Option<BackendHandle> {
        let slot = self.session_slots.get(&session)?;
        let object = self.object_handles.resolve(object)?;
        (object.slot == *slot).then_some(object.handle)
    }

    /// The virtual handle of an object that `session` can see, if it has one.
    pub fn known_object(
        &self,
        session: VirtualHandle,
        handle: BackendHandle,
    ) -> Option<VirtualHandle> {
        let slot = *self.session_slots.get(&session)?;
        self.object_handles.resolve_backend(BackendObject { slot, handle })
    }

    /// [`Self::known_object`], if it is the handle of a session object from before a
    /// login ended, or of a session that is being closed: `handle` may name another
    /// object since.
    pub fn outdated_session_object(
        &self,
        session: VirtualHandle,
        handle: BackendHandle,
    ) -> Option<VirtualHandle> {
        let known = self.known_object(session, handle)?;
        let outdated = self.facts_outdated(known, self.object_handles.registered_at(known)?);
        let gone = self.session_objects.iter().any(|(session, objects)| {
            objects.contains(&known)
                && (outdated || self.session_handles.suspended_backend(*session).is_some())
        });
        gone.then_some(known)
    }

    /// The virtual handle of an object that a call on `session` returned. It
    /// stands for nothing if the session was closed meanwhile.
    pub fn register_object(
        &mut self,
        session: VirtualHandle,
        handle: BackendHandle,
    ) -> VirtualHandle {
        match self.session_slots.get(&session) {
            Some(&slot) => self.object_handles.insert(BackendObject { slot, handle }),
            None => self.object_handles.unmapped(),
        }
    }

    /// Map an object of the slot that this client has sessions on, or of slot 0.
    #[cfg(test)]
    pub fn map_test_object(&mut self, handle: BackendHandle) -> VirtualHandle {
        let slot = self.session_slots.values().next().copied();
        let slot = slot.unwrap_or(BackendSlotId(pkcs11_proxy_ng_types::CkSlotId(0)));
        self.object_handles.insert(BackendObject { slot, handle })
    }

    #[cfg(test)]
    pub fn mapped_handle(&self, object: VirtualHandle) -> Option<BackendHandle> {
        self.object_handles.resolve(object).map(|object| object.handle)
    }

    /// Remove sessions for a specific slot. Returns backend handles to close.
    pub fn remove_sessions_for_slot(&mut self, slot: BackendSlotId) -> Vec<BackendHandle> {
        let to_remove: Vec<VirtualHandle> =
            self.session_slots.iter().filter(|(_, s)| **s == slot).map(|(vh, _)| *vh).collect();

        let mut backend_handles = Vec::with_capacity(to_remove.len());
        for vh in to_remove {
            self.session_slots.remove(&vh);
            self.message_operations.retain(|(session, _), _| *session != vh);
            // Evict each closed session's session objects (B2) together with
            // their cached unique IDs so recycled virtual handles cannot return
            // stale ids. Also evict the created-set entries so a recycled
            // virtual handle cannot inherit created-status.
            if let Some(objects) = self.session_objects.remove(&vh) {
                for object in objects {
                    self.forget_object(object);
                }
            }
            if let Some(bh) = self.session_handles.remove(vh) {
                backend_handles.push(bh);
            }
        }
        self.login_ended(slot);
        backend_handles
    }

    /// The login on `slot` ended: by `C_Logout`, or because the last session
    /// closed.
    pub fn login_ended(&mut self, slot: BackendSlotId) {
        self.login_state.remove(&slot);
        self.contended_slot_login.remove(&slot);
        self.forget_object_facts(slot);
    }

    /// When a login ends, the provider drops the private objects, and it may give
    /// their numbers to other objects. The mappings stay, because some providers
    /// keep the objects, but nothing learned before may decide what a client can do
    /// with the object that has the number now.
    fn forget_object_facts(&mut self, slot: BackendSlotId) {
        self.facts_expired.insert(slot, Moment::now());
        let handles = &self.object_handles;
        let elsewhere = |object: &VirtualHandle| {
            handles.resolve(*object).is_some_and(|object| object.slot != slot)
        };
        self.object_metadata.retain(|object, _| elsewhere(object));
        self.token_object_metadata.retain(|object, _| elsewhere(object));
        self.created_objects.retain(elsewhere);
        self.attr_cache.retain(|(object, _), _| elsewhere(object));
    }

    /// Whether a login ended after `learned`, so that the number of `object` may name
    /// another object since. Also true for a handle that stands for nothing.
    fn facts_outdated(&self, object: VirtualHandle, learned: Moment) -> bool {
        self.object_handles.resolve(object).is_none_or(|object| {
            self.facts_expired.get(&object.slot).is_some_and(|expired| learned < *expired)
        })
    }

    /// This client created `object` with a call that began at `started`, and may use
    /// it until its login ends.
    pub fn record_created(&mut self, object: VirtualHandle, started: Moment) {
        if !self.facts_outdated(object, started) {
            self.created_objects.insert(object);
        }
    }

    /// Drop everything known about an object that is gone.
    pub fn forget_object(&mut self, object: VirtualHandle) {
        self.object_handles.remove(object);
        for objects in self.session_objects.values_mut() {
            objects.remove(&object);
        }
        self.object_metadata.remove(&object);
        self.token_object_metadata.remove(&object);
        self.created_objects.remove(&object);
        self.object_private.remove(&object);
        self.attr_cache.retain(|(cached, _), _| *cached != object);
    }

    /// Record `object` as a session object (CKA_TOKEN=false) created in
    /// `session`, so its virtual handle is evicted when that session closes (B2).
    pub fn record_session_object(&mut self, session: VirtualHandle, object: VirtualHandle) {
        self.session_objects.entry(session).or_default().insert(object);
    }

    /// Remove one session. If it was the final session this logical client
    /// held for the slot, clear the corresponding logical login state.
    pub fn remove_session(&mut self, session: VirtualHandle) -> Option<BackendHandle> {
        let slot = self.session_slots.remove(&session);
        let backend_handle = self.session_handles.remove(session);
        self.message_operations.retain(|(owned_session, _), _| *owned_session != session);
        // Evict the session's session objects: the backend destroys them on
        // close, so the virtual handles must not linger and alias a recycled
        // backend object number (B2).  Cached unique IDs and created-set
        // entries are evicted alongside object handles so a recycled virtual
        // handle cannot return stale metadata or inherit created-status.
        if let Some(objects) = self.session_objects.remove(&session) {
            for object in objects {
                self.forget_object(object);
            }
        }
        if let Some(slot) = slot {
            let has_remaining_session_for_slot = self.session_slots.values().any(|s| *s == slot);
            if !has_remaining_session_for_slot {
                self.login_ended(slot);
            }
        }
        backend_handle
    }

    /// Whether this context holds any open backend session. The single
    /// "has open sessions" criterion for eviction parity: the admission
    /// capacity path (M4) and the idle reaper (D4) both refuse to drop
    /// such a context on lease expiry alone. Suspended (mid-close)
    /// mappings count — the backend session is still open.
    pub fn has_open_backend_sessions(&self) -> bool {
        self.session_handles.backend_handles().next().is_some()
    }

    /// Prepare teardown: collect backend session handles, then clear maps.
    /// Returns the backend session handles that must be closed via the
    /// backend trait. The CALLER is responsible for calling
    /// backend.close_session() for each.
    pub fn teardown(&mut self) -> Vec<u64> {
        let backend_sessions: Vec<u64> =
            self.session_handles.backend_handles().map(|backend| backend.0).collect();
        self.session_handles.clear();
        self.session_slots.clear();
        self.object_handles.clear();
        self.object_metadata.clear();
        self.token_object_metadata.clear();
        self.session_objects.clear();
        self.created_objects.clear();
        self.object_private.clear();
        self.attr_cache.clear();
        self.login_state.clear();
        self.contended_slot_login.clear();
        self.message_operations.clear();
        backend_sessions
    }
}

/// One slot needing a last-holder backend logout at teardown (D6(2)/D9).
#[derive(Debug, Clone, Copy)]
pub struct SlotLogout {
    /// Slot whose shared backend login must be released.
    pub slot: BackendSlotId,
    /// A backend session on that slot, open at plan time, to carry the
    /// `C_Logout` call. Best-effort: the executor substitutes a live session
    /// when this one raced shut.
    pub via_session: u64,
    /// The departed context's logical login for the slot. When no live
    /// carrier survives, the transient carrier opens read-write for an SO
    /// login (PKCS#11 defines no "R/O SO Functions" state) and read-only
    /// otherwise (Q01-P1).
    pub login: LoginState,
}

/// Backend actions required to tear down one departed context (D6(2)/D9
/// shared tenancy model). Computed by
/// [`ContextManager::plan_removed_context_teardown`] after the context leaves
/// the live map, so every liveness probe inside observes only live tenants.
#[derive(Debug, Default)]
pub struct ContextTeardownPlan {
    /// Departing context's backend sessions that are safe to close: each is
    /// unreferenced by every live context (refcount check — sessions are
    /// per-context owned, so this is normally all of them).
    pub sessions_to_close: Vec<u64>,
    /// Slots where the departing context held the last logical login: each
    /// needs one real backend `C_Logout`, executed BEFORE the sessions close.
    pub slot_logouts: Vec<SlotLogout>,
}

/// Manages all active logical client instances (ADR-0002 §3, §9, §10).
///
/// The `contexts` map is a `DashMap` (sharded concurrent hashmap) rather
/// than `RwLock<HashMap>` so that concurrent RPC handlers touching
/// *different* `ClientContextId` shards don't serialize on a global
/// write lock. The single-key critical section (insert / remove / a
/// `get_mut` callback) is still atomic via per-shard locking.
pub struct ContextManager {
    contexts: Arc<DashMap<ClientContextId, LogicalClientInstance>>,
    slot_map: Arc<RwLock<SlotMap>>,
    lease_duration: std::time::Duration,
    max_contexts: usize,
    /// Longest idle time while holding sessions (D4): bounds the
    /// session-holding exemption in `is_reapable`. Production value is
    /// `MAX_CONTEXT_IDLE`; tests shrink it via
    /// `new_with_max_context_idle`.
    max_context_idle: std::time::Duration,
    /// Cache of `(label, serial)` per backend slot, captured when the daemon
    /// last read `C_GetTokenInfo` for an authorization check (M9). Authorization
    /// is otherwise a blocking backend call on every discovery/open. Entries are
    /// invalidated explicitly on slot re-registration AND expire after
    /// `TOKEN_INFO_CACHE_TTL`, so a token swapped without a re-registration is
    /// re-read within at most the TTL — the cache never authorizes against a
    /// token-identity older than that.
    token_info_cache: Arc<DashMap<BackendSlotId, (Instant, String, String)>>,
    /// Mutation serialization for the token-info cache (T09). Every cache
    /// write (insert, generation-checked insert, remove) and every
    /// reinit invalidation (remove + generation advance) holds this lock,
    /// so a publication's generation check and a reinit's advance cannot
    /// interleave: either the publication lands before the invalidation
    /// (and is removed by it) or it observes the new generation and skips.
    /// The critical sections touch only the map and the atomic — no
    /// backend operation — so this cannot wedge a call. A poisoned mutex
    /// (unreachable: the sections cannot panic) recovers via `into_inner`.
    token_info_publication: Arc<std::sync::Mutex<()>>,
    /// Per-slot serialization lock for login/logout (M5). The cross-context
    /// login-state scan, the backend `C_Login`, and the `login_state` insert
    /// must be atomic per slot. Without it, two clients racing the FIRST login
    /// on a shared token both observe "no other login", both take the real
    /// `C_Login` path, and the second is answered `USER_ALREADY_LOGGED_IN` by
    /// the already-logged-in token instead of the synthesized logical OK. One
    /// lock per slot id; different slots log in concurrently.
    login_locks: Arc<DashMap<BackendSlotId, Arc<Mutex<()>>>>,
    /// Per-slot login-holder index (W1-L13-17): the context ids holding
    /// logical `login_state` for each slot, so the login fast path finds
    /// other holders in O(holders) instead of scanning all contexts O(N)
    /// under the per-slot login lock.
    ///
    /// The index is a HINT, never authoritative: candidates are
    /// live-verified against their context's actual `login_state`,
    /// stale ids are pruned on verified miss, and the holderless-backend
    /// reconcile + teardown paths use the authoritative full scan.
    /// Maintained at every production `login_state` mutation site
    /// (login/logout/close/teardown); both notes are idempotent.
    slot_login_holders: Arc<DashMap<BackendSlotId, HashSet<ClientContextId>>>,
    /// Daemon-wide authz generation (W1-L13-18). Cached token-object metadata
    /// is tagged with the generation at fetch time and reusable only while
    /// current. Revoked (bumped) by every daemon-wide object mutation —
    /// `C_DestroyObject` and `C_InitToken` — so a cross-client backend handle
    /// recycling event can never validate a stale cached entry.
    authz_generation: AtomicU64,
    /// Running destroys, at most one per backend object. Locked before
    /// `contexts`.
    destroys: std::sync::Mutex<HashMap<BackendObject, RunningDestroy>>,
    /// Outstanding per-principal session-quota reservations (W1-L6-04):
    /// opens that passed the quota check but have not registered yet.
    /// The quota check-and-reserve is atomic under this mutex, so
    /// concurrent opens cannot exceed the cap. Entries are removed when
    /// their count reaches zero, keeping the map bounded by the number of
    /// principals with in-flight opens.
    ///
    /// Lock order: quota mutex OUTER, contexts-DashMap shard guards INNER
    /// (transient, inside `session_count_for_principal`). Never acquire
    /// this mutex while holding a contexts guard.
    session_quota_reservations: Arc<std::sync::Mutex<HashMap<String, usize>>>,
    /// Transient-carrier sessions whose close failed (Q01-P1): stray native
    /// sessions no mapping owns. Recorded from inside completion ownership
    /// (so caller timeout/cancellation cannot lose the record) alongside
    /// the F-01 warn; the next login reconciles the login side. One entry
    /// per failed carrier close — the carrier runs at most once per
    /// last-holder-out, so this stays tiny.
    carrier_cleanup_ledger: Arc<std::sync::Mutex<Vec<UnresolvedCarrierCleanup>>>,
    /// Cumulative admission total (Q02 no-admission proof): every
    /// successful `create_context` insert. Monotonic — unlike the live
    /// map size, it survives a later removal, so an admit-then-cleanup
    /// sequence stays visible. Read only by tests; never by admission
    /// logic, so it cannot change production behavior.
    total_contexts_created: AtomicU64,
    /// Cumulative removal total (Q02 no-admission proof): every context
    /// taken out of the live map (finalize, lease eviction, capacity
    /// reclaim). Paired with `total_contexts_created`; read only by
    /// tests.
    total_contexts_removed: AtomicU64,
    /// Outstanding context-admission reservations (Q18/SEC-H2): reserves
    /// that passed the cap check but have not inserted yet. The cap check
    /// (`live contexts + outstanding < max_contexts`) and the reserve are
    /// one critical section under this mutex, so concurrent creators
    /// cannot both pass the check at cap.
    ///
    /// Lock order: admission mutex OUTER, contexts-DashMap shard guards
    /// INNER (transient, inside the reserve check and the admission-time
    /// eviction). Never acquire this mutex while holding a contexts guard.
    context_admission_reservations: Arc<std::sync::Mutex<usize>>,
    /// Live transport connections by peer key, shared with the
    /// listeners' tracked streams. Listeners register on accept and
    /// unregister on drop; `Initialize` resolves its own connection
    /// here and contexts keep only a `Weak` to it, so a dead
    /// connection makes its contexts reapable/replaceable without the
    /// registry ever keeping a context (or connection) alive.
    connection_registry: Arc<ConnectionRegistry>,
}

/// A transient-carrier session left open by a failed carrier close
/// (Q01-P1): native cleanup the daemon could not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnresolvedCarrierCleanup {
    /// Slot the carrier was opened on.
    pub(crate) slot: BackendSlotId,
    /// Native handle of the stray session.
    pub(crate) session: u64,
    /// The close `CK_RV` that stranded it, when the close returned one.
    /// `None` when the carrier sequence unwound (backend panic — the
    /// `Pkcs11Backend` trait states no panic contract, so the call never
    /// produced an RV and none is invented): the carrier's fate is
    /// unknown, only that no mapping owns it.
    pub(crate) rv: Option<CkRv>,
}

/// Drop guard recording an unresolved carrier when the transient-carrier
/// sequence unwinds (F3). Armed once the carrier handle exists; disarmed
/// as soon as the native close returns (success or failure — the
/// failure path records its own `Some(rv)` entry). On unwind the guard
/// pushes an `rv: None` entry: the session is mapped nowhere and its
/// fate is unknown, but the ownership gap is recorded instead of lost.
struct UnresolvedCarrierGuard {
    ledger: Arc<std::sync::Mutex<Vec<UnresolvedCarrierCleanup>>>,
    slot: BackendSlotId,
    session: u64,
    armed: bool,
}

impl UnresolvedCarrierGuard {
    fn armed(
        ledger: Arc<std::sync::Mutex<Vec<UnresolvedCarrierCleanup>>>,
        slot: BackendSlotId,
        session: u64,
    ) -> Self {
        Self { ledger, slot, session, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UnresolvedCarrierGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(UnresolvedCarrierCleanup { slot: self.slot, session: self.session, rv: None });
    }
}

/// Outcome of one owned transient-carrier sequence (Q01-P1), computed
/// inside the blocking closure.
#[derive(Debug)]
enum TransientCarrierOutcome {
    /// Open→logout→close all executed; `logout` reports the release. A
    /// failed close is already ledger-recorded at this point.
    Settled { logout: CkResult<()> },
    /// The carrier open failed; nothing was opened, nothing to clean.
    OpenFailed(CkRv),
}

/// Maximum age of a cached `(label, serial)` before an authorization check
/// re-reads `C_GetTokenInfo`. Bounds the staleness of token-policy decisions
/// after an undetected runtime token change (M9).
const TOKEN_INFO_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

/// RAII guard marking a backend operation in flight for one context. While it
/// lives, eviction skips that context (see `ContextManager::begin_operation`).
#[derive(Clone)]
pub struct OperationGuard {
    inner: Arc<OperationGuardInner>,
}

struct OperationGuardInner {
    manager: Arc<ContextManager>,
    id: ClientContextId,
    counter: Arc<AtomicI64>,
}

impl OperationGuard {
    fn new(manager: Arc<ContextManager>, id: ClientContextId, counter: Arc<AtomicI64>) -> Self {
        Self { inner: Arc::new(OperationGuardInner { manager, id, counter }) }
    }

    pub(crate) fn belongs_to(&self, manager: &Arc<ContextManager>, id: &ClientContextId) -> bool {
        Arc::ptr_eq(&self.inner.manager, manager) && self.inner.id == *id
    }
}

impl Drop for OperationGuardInner {
    fn drop(&mut self) {
        // Refresh last_active before publishing in_flight=0 and hold the DashMap
        // shard lock through the decrement.  Otherwise the reaper can remove the
        // context in the decrement-to-touch window after a long backend call.
        if let Some(mut ctx) = self.manager.contexts.get_mut(&self.id) {
            ctx.touch();
            self.counter.fetch_sub(1, Ordering::Relaxed);
        } else {
            self.counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// One outstanding per-principal session-quota slot (W1-L6-04), minted by
/// [`ContextManager::try_reserve_session_for_principal`]. Dropping it
/// releases the slot (the entry is removed at zero, bounding the map).
pub(crate) struct SessionQuotaReservation {
    reservations: Arc<std::sync::Mutex<HashMap<String, usize>>>,
    principal: String,
}

impl Drop for SessionQuotaReservation {
    fn drop(&mut self) {
        let mut reservations = self.reservations.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = reservations.get_mut(&self.principal) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                reservations.remove(&self.principal);
            }
        }
    }
}

/// One outstanding context-admission slot (Q18/SEC-H2), minted by
/// [`ContextManager::try_reserve_context`]. Dropping it releases the
/// slot — the release path for construction failure and cancellation
/// between reserve and insert. Mirrors [`SessionQuotaReservation`].
pub(crate) struct ContextAdmissionReservation {
    reservations: Arc<std::sync::Mutex<usize>>,
}

impl Drop for ContextAdmissionReservation {
    fn drop(&mut self) {
        let mut outstanding = self.reservations.lock().unwrap_or_else(|e| e.into_inner());
        *outstanding = outstanding.saturating_sub(1);
    }
}

/// Outcome of [`ContextManager::remove_context_if_idle`].
pub enum RemoveIfIdleOutcome {
    /// The context was removed; the caller owns teardown. Boxed: the
    /// instance is large and the other variants are fieldless.
    Removed(Box<LogicalClientInstance>),
    /// The context exists but has foreign operations in flight; it was
    /// left in place and the caller should refuse busy (retryable).
    Busy,
    /// No such context.
    Missing,
}

impl ContextManager {
    pub fn new(lease_duration: std::time::Duration, max_contexts: usize) -> Self {
        Self {
            contexts: Arc::new(DashMap::new()),
            slot_map: Arc::new(RwLock::new(SlotMap::new())),
            lease_duration,
            max_contexts,
            max_context_idle: MAX_CONTEXT_IDLE,
            token_info_cache: Arc::new(DashMap::new()),
            token_info_publication: Arc::new(std::sync::Mutex::new(())),
            login_locks: Arc::new(DashMap::new()),
            slot_login_holders: Arc::new(DashMap::new()),
            authz_generation: AtomicU64::new(0),
            destroys: std::sync::Mutex::new(HashMap::new()),
            session_quota_reservations: Arc::new(std::sync::Mutex::new(HashMap::new())),
            carrier_cleanup_ledger: Arc::new(std::sync::Mutex::new(Vec::new())),
            total_contexts_created: AtomicU64::new(0),
            total_contexts_removed: AtomicU64::new(0),
            context_admission_reservations: Arc::new(std::sync::Mutex::new(0)),
            connection_registry: ConnectionRegistry::new(),
        }
    }

    /// The shared live-connection registry. The daemon's listeners
    /// register each accepted connection here (via the tracked stream
    /// wrapper in `main`); `Initialize` resolves its connection from
    /// it. The same `Arc` backs both sides, so it is constructed with
    /// the manager and cloned out for the listeners.
    pub fn connection_registry(&self) -> Arc<ConnectionRegistry> {
        Arc::clone(&self.connection_registry)
    }

    /// Resolve the live connection state that carried `request`
    /// through this manager's registry (peer key from the request's
    /// transport extensions, as in `request_identity`).
    pub fn connection_state_for_request<T>(
        &self,
        request: &tonic::Request<T>,
    ) -> Option<Arc<ConnectionState>> {
        super::connection_state::connection_state_for_request(&self.connection_registry, request)
    }

    /// Add `connection` to `id`'s binding set on use (client
    /// reconnect): only a live `Some` state is added; `None` or a
    /// closed state never adds and never strips a live binding.
    /// Adding never evicts another live entry, so an older channel
    /// arriving late cannot displace a newer live channel (and vice
    /// versa). Unknown contexts are a no-op. Called from the one
    /// common dispatch path after the context-owner check has
    /// matched the request's transport identity to the context's
    /// owner, so a reconnected client keeps its context out of
    /// transport-dead reaping while ANY connection that has carried
    /// it still lives — and the context reaps normally once every
    /// bound connection has dropped.
    pub fn rebind_context_connection(
        &self,
        id: &ClientContextId,
        connection: Option<Arc<ConnectionState>>,
    ) {
        let Some(state) = connection.filter(|state| !state.is_closed()) else {
            return;
        };
        if let Some(ctx) = self.contexts.get(id) {
            ctx.rebind_connection(Some(state));
        }
    }

    /// Test constructor with an explicit idle cap (D4), so
    /// cap-expiry tests need not backdate activity by 24h (an
    /// `Instant` cannot precede boot on a fresh machine).
    #[doc(hidden)]
    pub fn new_with_max_context_idle(
        lease_duration: std::time::Duration,
        max_contexts: usize,
        max_context_idle: std::time::Duration,
    ) -> Self {
        let mut mgr = Self::new(lease_duration, max_contexts);
        mgr.max_context_idle = max_context_idle;
        mgr
    }

    /// Snapshot of carrier sessions stranded by failed carrier closes
    /// (Q01-P1). Empty in the common case.
    #[cfg(test)]
    pub(crate) fn unresolved_carrier_cleanups(&self) -> Vec<UnresolvedCarrierCleanup> {
        self.carrier_cleanup_ledger.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Current daemon-wide authz generation (W1-L13-18). Token-object
    /// metadata cached under an older generation is stale.
    pub fn authz_generation(&self) -> u64 {
        self.authz_generation.load(Ordering::SeqCst)
    }

    /// Revoke the daemon-wide authz generation (W1-L13-18), invalidating all
    /// cached token-object metadata. Called after every daemon-wide object
    /// mutation (`C_DestroyObject`, `C_InitToken`); session-object entries are
    /// unaffected (their lifetime is per-handle, not generational).
    pub fn revoke_authz_generation(&self) {
        self.authz_generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Announce a `C_DestroyObject` before its provider call. Destroys of one
    /// object take turns: when the first is done, the handle may already name
    /// another object, which the second must not destroy.
    pub(crate) fn begin_object_destroy(
        self: &Arc<Self>,
        client: &ClientContextId,
        handle: VirtualHandle,
        expected: BackendHandle,
    ) -> ObjectDestroyStart {
        let mut destroys = self.lock_destroys();
        let target = self.contexts.get(client).and_then(|ctx| {
            let object = ctx.object_handles.resolve(handle).filter(|o| o.handle == expected)?;
            let created = ctx.created_objects.contains(&handle)
                || ctx.session_objects.values().any(|objects| objects.contains(&handle));
            Some((object, ctx.object_handles.registered_at(handle)?, created))
        });
        let Some((object, target_known, target_created)) = target else {
            return ObjectDestroyStart::Stale;
        };
        if let Some(running) = destroys.get(&object) {
            return ObjectDestroyStart::Busy(running.ended.clone());
        }
        let (sender, ended) = watch::channel(());
        let running = RunningDestroy { target_known, target_created, reused: false, ended };
        destroys.insert(object, running);
        ObjectDestroyStart::Started(ObjectDestroy {
            manager: Arc::clone(self),
            object,
            _ended: sender,
        })
    }

    /// The provider returned `handle` as a new object, from a call made on
    /// `session` after `started`. Call this before registering it.
    ///
    /// If a destroy of that handle is in flight, the new object is either the one
    /// it destroys, found by another client before this call returned, or a later
    /// one that got the freed handle. It is a later one if the destroying client
    /// created its object itself, or knew the handle before this creation started.
    /// Then the mappings that exist now are dead: evict them here, and keep the
    /// destroy from evicting the new one.
    pub(crate) fn note_object_minted(
        &self,
        client: &ClientContextId,
        session: VirtualHandle,
        handle: BackendHandle,
        started: Moment,
    ) {
        let slot =
            self.contexts.get(client).and_then(|ctx| ctx.session_slots.get(&session).copied());
        let Some(slot) = slot else { return };
        let object = BackendObject { slot, handle };
        let mut destroys = self.lock_destroys();
        if let Some(destroy) = destroys.get_mut(&object)
            && (destroy.target_created || destroy.target_known < started)
        {
            self.evict_backend_object_everywhere(object);
            destroy.reused = true;
        }
        drop(destroys);
        // The number of a session object is free again only when the object is
        // gone: with its session, or at C_Logout. So a handle that is older than
        // this creation, or whose session is being closed, stands for such an
        // object. Closing its session would take the new object's handle along.
        for mut entry in self.contexts.iter_mut() {
            let ctx = entry.value_mut();
            let Some(old) = ctx.object_handles.resolve_backend(object) else { continue };
            let older = ctx.object_handles.registered_at(old).is_some_and(|known| known < started);
            let gone = ctx.session_objects.iter().any(|(session, objects)| {
                objects.contains(&old)
                    && (older || ctx.session_handles.suspended_backend(*session).is_some())
            });
            if gone {
                ctx.forget_object(old);
            }
        }
    }

    fn lock_destroys(&self) -> std::sync::MutexGuard<'_, HashMap<BackendObject, RunningDestroy>> {
        self.destroys.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Evict every mapping of `backend_object` in EVERY context (review
    /// F-02): a destroyed backend object is gone for all sessions and all
    /// contexts, so a mapping left behind in a non-destroying context
    /// would alias whatever object the provider mints next under the
    /// recycled handle number (cross-context ABA — the stale
    /// mint-recorded privacy bit and cached metadata would then describe
    /// the wrong object). Mirrors the per-context destroy hook exactly
    /// (mapping, session/token metadata, created-set,
    /// privacy bit, coalesced attributes); the destroyer's own context is
    /// covered too (idempotent). Synchronous DashMap sweep — no context
    /// guards are held across entries, and no activity/lease state is
    /// touched (a maintenance sweep is not client activity).
    pub fn evict_backend_object_everywhere(&self, backend_object: BackendObject) {
        for mut entry in self.contexts.iter_mut() {
            let ctx = entry.value_mut();
            let Some(virtual_object) = ctx.object_handles.resolve_backend(backend_object) else {
                continue;
            };
            ctx.forget_object(virtual_object);
        }
    }

    /// Per-slot login/logout serialization lock (M5). Acquire it (`.lock().await`)
    /// after resolving the slot and hold it across the cross-context login-state
    /// scan, the backend `C_Login`/`C_Logout`, and the `login_state` mutation, so
    /// concurrent logins on the same shared token cannot both take the real-login
    /// path. The lock is keyed by slot, so different slots are unaffected.
    pub fn slot_login_lock(&self, slot: BackendSlotId) -> Arc<Mutex<()>> {
        self.login_locks.entry(slot).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
    }

    pub(crate) async fn message_operation_lock(
        &self,
        ctx_id: &ClientContextId,
        virtual_session: VirtualHandle,
        operation: MessageOperation,
    ) -> CkResult<Arc<Mutex<MessageOperationState>>> {
        match self
            .get_context(ctx_id, |ctx| {
                if ctx.session_handles.resolve(virtual_session).is_none() {
                    return Err(CkRv::SESSION_HANDLE_INVALID);
                }
                Ok(ctx
                    .message_operations
                    .entry((virtual_session, operation))
                    .or_insert_with(|| Arc::new(Mutex::new(MessageOperationState::default())))
                    .clone())
            })
            .await
        {
            Some(result) => result,
            None => Err(CkRv::CRYPTOKI_NOT_INITIALIZED),
        }
    }

    /// Begin several message-operation transitions in caller-supplied fixed
    /// order.  The returned guards can move into the blocking provider closure
    /// so timeout/cancellation of the async handler cannot release them early.
    pub(crate) async fn begin_message_operation_transitions(
        &self,
        ctx_id: &ClientContextId,
        virtual_session: VirtualHandle,
        operations: &[MessageOperation],
    ) -> CkResult<Vec<MessageOperationTransition>> {
        let mut transitions = Vec::with_capacity(operations.len());
        for operation in operations {
            let state = self.message_operation_lock(ctx_id, virtual_session, *operation).await?;
            transitions.push(MessageOperationTransition::begin(state.lock_owned().await));
        }
        Ok(transitions)
    }

    /// Atomically suspend an active virtual session and return a completion
    /// token.  Suspended handles cannot be resolved by later RPCs.
    #[cfg(test)]
    pub(crate) fn begin_close_session(
        self: &Arc<Self>,
        ctx_id: &ClientContextId,
        virtual_session: VirtualHandle,
    ) -> Result<CloseSessionTransition, CloseSessionBeginError> {
        self.begin_close_session_with_guard(ctx_id, virtual_session, None)
    }

    pub(crate) fn begin_close_session_with_guard(
        self: &Arc<Self>,
        ctx_id: &ClientContextId,
        virtual_session: VirtualHandle,
        inherited_guard: Option<OperationGuard>,
    ) -> Result<CloseSessionTransition, CloseSessionBeginError> {
        let operation_guard = match inherited_guard {
            Some(guard) if guard.belongs_to(self, ctx_id) => guard,
            _ => self.begin_operation(ctx_id).ok_or(CloseSessionBeginError::ContextMissing)?,
        };
        let backend_handle = {
            let mut context =
                self.contexts.get_mut(ctx_id).ok_or(CloseSessionBeginError::ContextMissing)?;
            context
                .session_handles
                .suspend(virtual_session)
                .ok_or(CloseSessionBeginError::SessionMissing)?
        };
        Ok(CloseSessionTransition {
            manager: Arc::clone(self),
            context_id: ctx_id.clone(),
            virtual_session,
            backend_handle,
            _operation_guard: operation_guard,
            started: false,
            settled: false,
        })
    }

    /// Synchronous completion path used from a blocking provider thread.
    /// Mutate only the expected suspended tuple; stale completions are no-ops.
    fn complete_close_session(
        &self,
        ctx_id: &ClientContextId,
        virtual_session: VirtualHandle,
        expected_backend: BackendHandle,
        completion: CloseSessionCompletion,
    ) {
        let Some(mut context) = self.contexts.get_mut(ctx_id) else {
            return;
        };
        if context.session_handles.suspended_backend(virtual_session) != Some(expected_backend) {
            return;
        }

        match completion {
            CloseSessionCompletion::Terminal => {
                // W1-L13-17: keep the holder index exact — `remove_session`
                // drops the slot's login when its last session closes.
                let slot = context.session_slots.get(&virtual_session).copied();
                context.remove_session(virtual_session);
                if let Some(slot) = slot
                    && !context.session_slots.values().any(|s| *s == slot)
                {
                    self.note_login_released(ctx_id, slot);
                }
            }
            CloseSessionCompletion::Transient => {
                if !context.session_handles.reactivate_suspended(virtual_session, expected_backend)
                {
                    // The raw handle has been rebound to a newer virtual id.
                    // Keep the old mapping quarantined and discard stale shape.
                    context
                        .message_operations
                        .retain(|(session, _), _| *session != virtual_session);
                }
            }
            CloseSessionCompletion::Ambiguous => {
                context.message_operations.retain(|(session, _), _| *session != virtual_session);
            }
        }
    }

    /// Cached `(label, serial)` for `backend_slot` if it was read within
    /// `TOKEN_INFO_CACHE_TTL`; otherwise `None` (the caller must re-read it).
    pub fn cached_token_info(&self, backend_slot: BackendSlotId) -> Option<(String, String)> {
        self.cached_token_info_within(backend_slot, TOKEN_INFO_CACHE_TTL)
    }

    /// Look up the backend slot that owns `virtual_session` within context
    /// `ctx_id`. Returns `None` when the context does not exist or the session
    /// is not registered in `session_slots`.
    pub async fn slot_for_session(
        &self,
        ctx_id: &ClientContextId,
        virtual_session: VirtualHandle,
    ) -> Option<BackendSlotId> {
        self.get_context(ctx_id, |ctx| ctx.session_slots.get(&virtual_session).copied())
            .await
            .flatten()
    }

    /// Return the cached [`ObjectMetadata`] for `virtual_object` within context
    /// `ctx_id`, or `None` on a cache miss.
    ///
    /// Session objects hit the per-handle cache. Token objects hit only while
    /// their entry's authz generation is current (W1-L13-18); a revoked entry
    /// is dropped eagerly and reads as a miss. The caller must fetch from the
    /// backend via `fetch_object_metadata` when this returns `None`.
    pub async fn object_metadata(
        &self,
        ctx_id: &ClientContextId,
        virtual_object: u64,
    ) -> Option<ObjectMetadata> {
        let generation = self.authz_generation.load(Ordering::SeqCst);
        self.get_context(ctx_id, |ctx| {
            let vh = VirtualHandle(virtual_object);
            if let Some(meta) = ctx.object_metadata.get(&vh) {
                return Some(meta.clone());
            }
            match ctx.token_object_metadata.get(&vh) {
                Some(gated) if gated.generation == generation => Some(gated.meta.clone()),
                // Stale generation: drop eagerly so the entry can never
                // validate a later gate call.
                Some(_) => {
                    ctx.token_object_metadata.remove(&vh);
                    None
                }
                None => None,
            }
        })
        .await
        .flatten()
    }

    /// Cache [`ObjectMetadata`] for `virtual_object` within context `ctx_id`.
    ///
    /// Session objects (`!meta.is_token`) are cached and evicted together with
    /// the virtual object handle (on `C_DestroyObject`, session close, or
    /// context teardown) so a recycled virtual handle can never return stale
    /// metadata within one context.
    ///
    /// Token objects (`meta.is_token == true`) are cached tagged with the
    /// current authz generation (W1-L13-18): gated reuse within the generation
    /// avoids a backend round-trip, and any daemon-wide object mutation
    /// revokes the generation so a cross-client backend handle recycling event
    /// cannot cause a stale authorization decision (the I2 never-cache rule,
    /// made generational).
    ///
    /// `read` is from before the metadata was read. No-ops silently when it is out
    /// of date or the context no longer exists.
    pub async fn cache_object_metadata(
        &self,
        ctx_id: &ClientContextId,
        virtual_object: u64,
        meta: ObjectMetadata,
        read: MetadataRead,
    ) {
        let object = VirtualHandle(virtual_object);
        let _ = self
            .get_context(ctx_id, |ctx| {
                if ctx.facts_outdated(object, read.started) {
                    return;
                }
                if meta.is_token {
                    let generation = read.generation;
                    ctx.token_object_metadata
                        .insert(object, GatedObjectMetadata { generation, meta });
                } else if ctx
                    .object_handles
                    .registered_at(object)
                    .is_some_and(|known| known < read.started)
                {
                    // A younger handle may stand for another object, which got the
                    // number after the read.
                    ctx.object_metadata.insert(object, meta);
                }
            })
            .await;
    }

    /// Take this before reading object metadata from the provider.
    pub fn begin_metadata_read(&self) -> MetadataRead {
        MetadataRead { started: Moment::now(), generation: self.authz_generation() }
    }

    /// `C_Logout` in the provider. It ends the login of every client.
    pub(crate) fn provider_logout(
        &self,
        backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend,
        session: CkSessionHandle,
        slot: BackendSlotId,
    ) -> CkResult<()> {
        backend.logout(session)?;
        self.provider_login_ended(slot);
        Ok(())
    }

    fn provider_login_ended(&self, slot: BackendSlotId) {
        for mut context in self.contexts.iter_mut() {
            context.forget_object_facts(slot);
        }
    }

    // --- R2 attribute coalescer accessors ---

    /// Return the cached [`CachedAttr`] for `(object, attr)` within context `ctx_id`,
    /// or `None` on a cache miss.
    ///
    /// A `None` result means either the attribute has never been cached for this object,
    /// or the object's cache entries were evicted (session close / context teardown).
    /// The caller should forward the request to the backend and then call
    /// [`attr_cache_put`](Self::attr_cache_put) when the coalescer is enabled.
    pub async fn attr_cache_get(
        &self,
        ctx_id: &ClientContextId,
        object: u64,
        attr: CkAttributeType,
    ) -> Option<CachedAttr> {
        self.get_context(ctx_id, |ctx| ctx.attr_cache.get(&(VirtualHandle(object), attr)).cloned())
            .await
            .flatten()
    }

    /// Borrow a cached attribute to build a response without cloning the
    /// entry out of the map (W1-L13-15: single copy on the coalescer hit
    /// path — only the wire encoding allocates). Returns `None` on a cache
    /// miss or when the context is gone.
    pub async fn attr_cache_get_with<R>(
        &self,
        ctx_id: &ClientContextId,
        object: u64,
        attr: CkAttributeType,
        f: impl FnOnce(&CachedAttr) -> R,
    ) -> Option<R> {
        self.get_context(ctx_id, |ctx| ctx.attr_cache.get(&(VirtualHandle(object), attr)).map(f))
            .await
            .flatten()
    }

    /// Store a [`CachedAttr`] for `(object, attr)` within context `ctx_id`.
    ///
    /// No-ops silently when the context no longer exists (the backend result is
    /// still forwarded to the caller; only the caching step is skipped).
    pub async fn attr_cache_put(
        &self,
        ctx_id: &ClientContextId,
        object: u64,
        attr: CkAttributeType,
        entry: CachedAttr,
    ) {
        let _ = self
            .get_context(ctx_id, |ctx| {
                ctx.attr_cache.insert((VirtualHandle(object), attr), entry);
            })
            .await;
    }

    /// Drop ALL cached attribute entries for `object` within context `ctx_id`.
    ///
    /// Called when a virtual object handle is invalidated (e.g. `C_DestroyObject`)
    /// so a reused virtual handle cannot serve stale cached attributes from a prior
    /// object. No-ops silently when the context is gone.
    pub async fn attr_cache_invalidate_object(&self, ctx_id: &ClientContextId, object: u64) {
        let _ = self
            .get_context(ctx_id, |ctx| {
                ctx.attr_cache.retain(|(vh, _), _| *vh != VirtualHandle(object));
            })
            .await;
    }

    /// Clear ALL cached attribute entries for context `ctx_id` (e.g. after `C_Logout`).
    ///
    /// Per PKCS#11, `C_Logout` invalidates an application's handles to private objects
    /// on the token; the coalescer must not serve cached attributes of those handles
    /// after logout. Evicting the entire cache is conservative and correct: it also
    /// clears public-object entries, which is only a performance miss, not a correctness
    /// issue. Distinguishing private vs. public would require `CKA_PRIVATE` to be
    /// tracked per handle — which the cache does not do. No-ops silently when the
    /// context is gone.
    pub async fn attr_cache_clear(&self, ctx_id: &ClientContextId) {
        let _ = self
            .get_context(ctx_id, |ctx| {
                ctx.attr_cache.clear();
            })
            .await;
    }

    /// Return `true` when `virtual_object` was minted (generated, created,
    /// unwrapped) by context `ctx_id` in this session — i.e. it is present in
    /// the context's `created_objects` set.
    ///
    /// Used by `gate_object_handle` to allow a confined principal to use keys
    /// it just generated even when the backend-assigned `CKA_UNIQUE_ID` is not
    /// in its pre-configured `objects` grant.
    ///
    /// Returns `false` when the context is gone (fail-safe: treat absence as
    /// not-created so the gate does not skip its normal policy check).
    pub async fn object_was_created_here(
        &self,
        ctx_id: &ClientContextId,
        virtual_object: u64,
    ) -> bool {
        self.get_context(ctx_id, |ctx| ctx.created_objects.contains(&VirtualHandle(virtual_object)))
            .await
            .unwrap_or(false)
    }

    /// Issue #36: mint-recorded privacy bit for a backend object, when
    /// this context minted it (creation-template declaration). `None`
    /// for foreign, found (non-minted), or unrecorded objects.
    pub async fn mint_recorded_private(
        &self,
        ctx_id: &ClientContextId,
        session: VirtualHandle,
        backend_object: CkObjectHandle,
    ) -> Option<bool> {
        self.get_context(ctx_id, |ctx| {
            ctx.known_object(session, BackendHandle(backend_object.0))
                .and_then(|virtual_object| ctx.object_private.get(&virtual_object).copied())
        })
        .await
        .flatten()
    }

    /// Issue #35: true when no OTHER live context holds sessions on the
    /// slot backing `virtual_session`. Sync in-memory scan (no backend
    /// I/O): session objects die with their owner session
    /// (spec-mandated), so when sole, an unmapped session handle found
    /// via our own backend session can only be our own backend-rotated
    /// object (Haskoki bumps private handles at logout; post-login
    /// find mints fresh values) or an out-of-band object a direct app
    /// would equally see — both transparent to admit. With another
    /// tenant present, unmapped session handles stay hidden
    /// (CROSS-PROC-001). Unknown sessions fail closed (`false`).
    pub async fn sole_session_holder_for_session(
        &self,
        exclude: &ClientContextId,
        virtual_session: u64,
    ) -> bool {
        let slot = self
            .get_context(exclude, |ctx| {
                ctx.session_slots.get(&VirtualHandle(virtual_session)).copied()
            })
            .await
            .flatten();
        let Some(slot) = slot else {
            return false;
        };
        !self.contexts.iter().any(|entry| {
            entry.key() != exclude && entry.value().session_slots.values().any(|s| *s == slot)
        })
    }

    fn cached_token_info_within(
        &self,
        backend_slot: BackendSlotId,
        ttl: std::time::Duration,
    ) -> Option<(String, String)> {
        self.token_info_cache.get(&backend_slot).and_then(|entry| {
            let (cached_at, label, serial) = entry.value();
            (cached_at.elapsed() < ttl).then(|| (label.clone(), serial.clone()))
        })
    }

    /// Record the `(label, serial)` read for `backend_slot`.
    ///
    /// Serialized under the publication lock with every other cache
    /// mutation. Backend-fetch publishers must prefer
    /// [`cache_token_info_if_generation`](Self::cache_token_info_if_generation):
    /// this unconditional form is for values known fresh (tests, slot
    /// discovery) and must never publish a fetch that started before a
    /// possible reinit.
    pub fn cache_token_info(&self, backend_slot: BackendSlotId, label: String, serial: String) {
        let _guard =
            self.token_info_publication.lock().unwrap_or_else(|poison| poison.into_inner());
        self.token_info_cache.insert(backend_slot, (Instant::now(), label, serial));
    }

    /// Record the `(label, serial)` read for `backend_slot` only if no
    /// daemon-wide invalidation happened since `generation` was captured
    /// (T09). Returns `true` when published.
    ///
    /// A metadata lookup started before a reinit must not reinsert stale
    /// label/serial after the invalidation: the caller captures
    /// [`authz_generation`](Self::authz_generation) BEFORE the backend
    /// fetch and publishes through here AFTER. The generation check and
    /// the insert run atomically under the publication lock, and the
    /// reinit path removes + advances under the same lock — a bare
    /// check-then-insert without the lock would still race. A skipped
    /// publication is only a cache miss (the caller already holds the
    /// fetched values for its own decision); the next lookup refetches.
    pub fn cache_token_info_if_generation(
        &self,
        backend_slot: BackendSlotId,
        label: String,
        serial: String,
        generation: u64,
    ) -> bool {
        let _guard =
            self.token_info_publication.lock().unwrap_or_else(|poison| poison.into_inner());
        if self.authz_generation.load(Ordering::SeqCst) != generation {
            return false;
        }
        self.token_info_cache.insert(backend_slot, (Instant::now(), label, serial));
        true
    }

    /// Drop any cached token info for `backend_slot` (the token may have changed).
    pub fn invalidate_token_info(&self, backend_slot: BackendSlotId) {
        let _guard =
            self.token_info_publication.lock().unwrap_or_else(|poison| poison.into_inner());
        self.token_info_cache.remove(&backend_slot);
    }

    /// Drop the cached token info for `backend_slot` AND advance the authz
    /// generation, atomically under the publication lock (T09). Called from
    /// the InitToken backend-completion closure on actual success — before
    /// the result is published — so the invalidation lands even if the RPC
    /// future already timed out or was cancelled, and so a concurrent
    /// old-generation lookup cannot reinsert stale label/serial after it.
    /// Sessions, logins and handles are untouched: a successful reinit is a
    /// metadata event, not a session eviction (OASIS reports SESSION_EXISTS
    /// when sessions are open; the daemon never fabricates destruction).
    pub fn invalidate_token_info_on_reinit(&self, backend_slot: BackendSlotId) {
        let _guard =
            self.token_info_publication.lock().unwrap_or_else(|poison| poison.into_inner());
        self.token_info_cache.remove(&backend_slot);
        self.authz_generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Populate slot map from backend's C_GetSlotList.
    pub async fn populate_slots(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
    ) -> CkResult<()> {
        let backend = backend.clone();
        let slots = tokio::task::spawn_blocking(move || backend.get_slot_list(true))
            .await
            .map_err(|_| CkRv::GENERAL_ERROR)??;
        let mut map = self.slot_map.write().await;
        for backend_slot in slots {
            map.register(BackendSlotId(backend_slot));
        }
        Ok(())
    }

    /// Register a single backend slot discovered at runtime.
    pub async fn register_slot(&self, backend_slot: BackendSlotId) {
        // A (re-)registration may reflect a changed token in the slot, so drop
        // any cached token info for it (M9).
        self.invalidate_token_info(backend_slot);
        self.slot_map.write().await.register(backend_slot);
    }

    /// Resolve virtual → backend slot ID.
    pub async fn resolve_slot(&self, virtual_slot: VirtualSlotId) -> Option<BackendSlotId> {
        self.slot_map.read().await.resolve(virtual_slot)
    }

    /// Get all virtual slot IDs.
    pub async fn virtual_slots(&self) -> Vec<VirtualSlotId> {
        self.slot_map.read().await.virtual_slots()
    }

    /// Map backend → virtual slot ID.
    pub async fn to_virtual_slot(&self, backend_slot: BackendSlotId) -> Option<VirtualSlotId> {
        self.slot_map.read().await.to_virtual(backend_slot)
    }

    /// Atomically check the context cap and reserve one admission slot
    /// when under it (Q18/SEC-H2). Returns `None` (at cap) or
    /// `Some(reservation)`; the reservation counts toward the cap until
    /// dropped (uncounted on unlimited managers, where no cap applies).
    /// `create_context` drops it once the context inserts (the live map
    /// then covers the slot); construction failure or cancellation
    /// between reserve and insert drops it and frees the slot — every
    /// return path releases, so the cap cannot leak.
    ///
    /// At capacity the reserve first reclaims expired sessionless contexts
    /// (the M4 admission-time eviction, unchanged: this path has no
    /// backend handle and so cannot close backend sessions; contexts
    /// holding sessions are reclaimed by the background reaper only past
    /// the idle cap, D4).
    ///
    /// Even a strict cap is an admission guardrail, not native isolation:
    /// admitted contexts still share one backend/native chain, and
    /// mutually untrusted clients or domains must not share the daemon
    /// (restart before switching). Multi-client isolation stays deferred.
    ///
    /// Lock order: admission mutex OUTER, contexts-DashMap shard guards
    /// INNER (transient). Never call while holding a contexts guard.
    ///
    /// Not `async`: mutex + DashMap ops need no `.await` (L5).
    pub(crate) fn try_reserve_context(&self) -> Option<ContextAdmissionReservation> {
        let mut outstanding =
            self.context_admission_reservations.lock().unwrap_or_else(|e| e.into_inner());
        if self.max_contexts > 0 && self.contexts.len() + *outstanding >= self.max_contexts {
            self.evict_expired_sessionless_for_admission();
            if self.contexts.len() + *outstanding >= self.max_contexts {
                return None;
            }
        }
        // Unlimited managers (`max_contexts == 0`, the pre-Q18 default in
        // tests) skip accounting; the guard is an uncounted RAII token
        // whose drop is a saturating no-op.
        if self.max_contexts > 0 {
            *outstanding += 1;
        }
        Some(ContextAdmissionReservation {
            reservations: Arc::clone(&self.context_admission_reservations),
        })
    }

    /// Reclaim expired sessionless contexts for one admission attempt
    /// (M4; called with the admission mutex held). Contexts holding
    /// backend sessions are left for the background reaper
    /// (`evict_expired`), which closes them properly once they pass the
    /// idle cap (D4).
    fn evict_expired_sessionless_for_admission(&self) {
        // ONLY contexts holding no open backend sessions: this path has no
        // backend handle and so cannot close backend sessions; dropping a
        // context that holds them would leak them.
        let now = std::time::Instant::now();
        let expired: Vec<_> = self
            .contexts
            .iter()
            .filter(|entry| {
                self.is_reapable(entry.value(), now) && !entry.value().has_open_backend_sessions()
            })
            .map(|entry| entry.key().clone())
            .collect();
        for id in &expired {
            // Re-check reapability atomically under the shard write
            // lock (same `remove_if` discipline as `evict_expired`):
            // a session registered, an operation started, or a touch
            // since the filter scan must not be dropped on stale
            // data without a backend close.
            if let Some((_, ctx)) = self.contexts.remove_if(id, |_, ctx| {
                self.is_reapable(ctx, now) && !ctx.has_open_backend_sessions()
            }) {
                // W1-L13-17: purge holder-index entries (sessionless
                // evictees hold no login by invariant; the purge is a
                // no-op then, and future-proofs the index if that ever
                // changes).
                for slot in ctx.login_state.keys() {
                    self.note_login_released(id, *slot);
                }
                self.total_contexts_removed.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    pub async fn create_context(&self, identity: Option<String>) -> CkResult<ClientContextId> {
        // Q18/SEC-H2: atomic admission. The cap check and the reservation
        // are one critical section under the admission mutex, so
        // concurrent creators cannot both pass the check at cap (the
        // pre-Q18 check-then-insert raced). The guard is dropped right
        // after insertion — the live map then covers the slot — and any
        // failure or cancellation between reserve and insert drops it and
        // frees the slot.
        //
        // Between insertion and the guard drop the new context counts
        // twice (live + outstanding); that transient double-count is the
        // safe direction (a concurrent reserve attempted in that window
        // is refused, never over-admitted).
        let reservation = match self.try_reserve_context() {
            Some(reservation) => reservation,
            None => {
                tracing::error!(
                    count = self.contexts.len(),
                    max = self.max_contexts,
                    "context limit reached"
                );
                return Err(CkRv::HOST_MEMORY);
            }
        };

        let ctx = LogicalClientInstance::new(identity);
        let id = ctx.id.clone();
        self.contexts.insert(id.clone(), ctx);
        self.total_contexts_created.fetch_add(1, Ordering::SeqCst);
        drop(reservation);
        Ok(id)
    }

    /// [`Self::create_context`] binding the new context to the
    /// connection that carried its `Initialize` (initial singleton
    /// binding set). Admission discipline is identical; only the
    /// stored connection binding differs.
    pub async fn create_context_with_connection(
        &self,
        identity: Option<String>,
        connection: Option<Arc<ConnectionState>>,
    ) -> CkResult<ClientContextId> {
        let reservation = match self.try_reserve_context() {
            Some(reservation) => reservation,
            None => {
                tracing::error!(
                    count = self.contexts.len(),
                    max = self.max_contexts,
                    "context limit reached"
                );
                return Err(CkRv::HOST_MEMORY);
            }
        };
        let ctx = LogicalClientInstance::new_with_connection(identity, connection);
        let id = ctx.id.clone();
        self.contexts.insert(id.clone(), ctx);
        self.total_contexts_created.fetch_add(1, Ordering::SeqCst);
        drop(reservation);
        Ok(id)
    }

    /// Initialize-path admission with same-identity orphan replacement.
    ///
    /// Identical to [`Self::create_context`] except at the cap: after the
    /// sessionless-expired reclaim (M4), if admission is still full it may
    /// atomically replace ONE existing context that is (a) owned by the
    /// SAME authenticated identity as the caller and (b) idle (no foreign
    /// operation in flight, the [`Self::remove_context_if_idle`]
    /// discipline with `own_guards = 0`). The removed context is returned
    /// to the caller, which MUST tear it down through
    /// [`Self::plan_removed_context_teardown`] +
    /// [`Self::execute_teardown_plans`] exactly like finalize — this
    /// method has no backend handle and closes nothing itself.
    ///
    /// Why: a client process that exits without Finalize leaves an
    /// orphaned context holding an admission slot until lease/lifetime
    /// expiry. At `max_contexts = 1` one such orphan wedges every later
    /// Initialize from the same logical client (observed with
    /// pkcs11-check's per-file processes at a 3600s lease). Letting the
    /// same identity replace its own idle orphan restores admission
    /// without weakening the guardrail across identities: a DIFFERENT
    /// identity at cap still gets `HOST_MEMORY` while the holder is
    /// connected, and a busy context is never replaced.
    ///
    /// Identity comparison is the stored
    /// [`LogicalClientInstance::authenticated_identity`] string against the
    /// `identity` string this method receives. Initialize passes
    /// `Some(identity.to_string())` for every auth mode, including
    /// unauthenticated — where every peer shares the single
    /// `"unauthenticated"` string, so identity alone cannot distinguish
    /// connections. The connection-aware sibling therefore ALSO requires
    /// the candidate be transport-dead or live in the SAME connection
    /// group as the caller (same process on UDS, same connection on
    /// TCP; see
    /// [`Self::create_context_replacing_idle_same_identity_on_connection`]);
    /// a different live group is never replaced. An absent identity
    /// (`None`, test/internal callers of `create_context`) never
    /// replaces anything.
    ///
    /// Lock order: admission mutex OUTER (held across the whole
    /// check → reclaim → replace → insert sequence, so no concurrent
    /// admission can observe or fill the freed slot), contexts-DashMap
    /// shard guards INNER (transient, inside the reclaim, the candidate
    /// scan, the predicate-remove, and the insert). Never call while
    /// holding a contexts guard.
    ///
    /// Intentionally `async` for the same reason as `create_context` (L5:
    /// uniform awaited-accessor shape; the empty future is zero-cost).
    pub async fn create_context_replacing_idle_same_identity(
        &self,
        identity: Option<String>,
    ) -> CkResult<(ClientContextId, Option<Box<LogicalClientInstance>>)> {
        self.create_context_replacing_idle_same_identity_on_connection(identity, None).await
    }

    /// Connection-aware form of
    /// [`Self::create_context_replacing_idle_same_identity`]: at the cap
    /// it may replace ONE idle context, only when that
    /// context is transport-dead (no live entry in its binding set —
    /// the exited-process orphan; on UDS the process has no live
    /// connections left) OR any live entry in its binding set is the
    /// same group as this `Initialize` (`connection`, resolved from
    /// the request's transport extensions: same process on UDS, same
    /// connection on TCP). A transport-dead context yields to any
    /// identity, so a crashed client cannot hold the cap for its whole
    /// lease. A context whose live set contains only
    /// different groups is NEVER replaced, even for the shared
    /// unauthenticated identity: a still-running client's live
    /// context survives another client's Initialize. The new context
    /// is bound to `connection` as its initial singleton set.
    pub async fn create_context_replacing_idle_same_identity_on_connection(
        &self,
        identity: Option<String>,
        connection: Option<Arc<ConnectionState>>,
    ) -> CkResult<(ClientContextId, Option<Box<LogicalClientInstance>>)> {
        let outstanding =
            self.context_admission_reservations.lock().unwrap_or_else(|e| e.into_inner());

        let mut replaced: Option<Box<LogicalClientInstance>> = None;
        if self.max_contexts > 0 && self.contexts.len() + *outstanding >= self.max_contexts {
            self.evict_expired_sessionless_for_admission();
        }
        if self.max_contexts > 0 && self.contexts.len() + *outstanding >= self.max_contexts {
            // Still full: try to free exactly one slot by replacing an
            // idle context, the caller's own before a disconnected one of
            // another identity. Candidate ids are collected
            // first (shard guards released), then each removal re-checks
            // idleness atomically under its shard write lock, so an op
            // that began after the scan can never be cut off.
            if let Some(want) = identity.as_deref() {
                let (mut candidates, others): (Vec<_>, Vec<_>) = self
                    .contexts
                    .iter()
                    .map(|entry| {
                        let own = entry.value().authenticated_identity.as_deref() == Some(want);
                        (own, entry.key().clone())
                    })
                    .partition(|(own, _)| *own);
                candidates.extend(others);
                for (_, candidate) in candidates {
                    match self.remove_context_if_replaceable(&candidate, want, connection.as_ref())
                    {
                        RemoveIfIdleOutcome::Removed(ctx) => {
                            replaced = Some(ctx);
                            break;
                        }
                        // Busy or live on a different connection: never
                        // replace; a later candidate may be replaceable.
                        // Missing: a concurrent removal freed a slot,
                        // which the cap re-check below observes.
                        RemoveIfIdleOutcome::Busy | RemoveIfIdleOutcome::Missing => {}
                    }
                }
            }
            // A replaced context frees exactly the slot this admission
            // takes, so admit unconditionally then. Otherwise the cap
            // must genuinely have room (a raced removal may have freed
            // one without a replacement).
            if replaced.is_none() && self.contexts.len() + *outstanding >= self.max_contexts {
                tracing::error!(
                    count = self.contexts.len(),
                    max = self.max_contexts,
                    "context limit reached"
                );
                return Err(CkRv::HOST_MEMORY);
            }
        }

        let ctx = LogicalClientInstance::new_with_connection(identity, connection);
        let id = ctx.id.clone();
        self.contexts.insert(id.clone(), ctx);
        self.total_contexts_created.fetch_add(1, Ordering::SeqCst);
        drop(outstanding);
        Ok((id, replaced))
    }

    /// Remove `id` only when it is idle AND replaceable by a new
    /// `Initialize` from `identity` on `request_connection`:
    /// transport-dead (no live entry in its binding set), or owned by
    /// the same identity with any live entry in its set being
    /// that same group (same process on UDS, same connection on
    /// TCP). The idle + liveness checks and the remove are atomic
    /// under the shard write lock (same discipline as
    /// [`Self::remove_context_if_idle`]), so an operation or a
    /// connection change landing after the candidate scan can never be
    /// cut off. A live context in a different group reports `Busy`
    /// (left intact; admission then refuses at the cap).
    fn remove_context_if_replaceable(
        &self,
        id: &ClientContextId,
        identity: &str,
        request_connection: Option<&Arc<ConnectionState>>,
    ) -> RemoveIfIdleOutcome {
        if let Some((_, ctx)) = self.contexts.remove_if(id, |_, ctx| {
            ctx.in_flight.load(Ordering::Relaxed) <= 0
                && (ctx.is_transport_dead()
                    || (ctx.authenticated_identity.as_deref() == Some(identity)
                        && ctx.same_connection_as(request_connection)))
        }) {
            self.total_contexts_removed.fetch_add(1, Ordering::SeqCst);
            return RemoveIfIdleOutcome::Removed(Box::new(ctx));
        }
        if self.contexts.contains_key(id) {
            RemoveIfIdleOutcome::Busy
        } else {
            RemoveIfIdleOutcome::Missing
        }
    }

    /// Returns the current number of active contexts.
    // Not `async`: a DashMap read needs no `.await` (L5).
    pub fn context_count(&self) -> usize {
        self.contexts.len()
    }

    /// Returns the currently active context IDs.
    // Not `async`: a DashMap read needs no `.await` (L5).
    pub fn context_ids(&self) -> Vec<ClientContextId> {
        self.contexts.iter().map(|entry| entry.key().clone()).collect()
    }

    /// Cumulative contexts ever admitted (Q02 no-admission proof).
    /// Monotonic: an admit-then-cleanup sequence still shows here after
    /// the live map returns to baseline.
    pub fn total_contexts_created(&self) -> u64 {
        self.total_contexts_created.load(Ordering::SeqCst)
    }

    /// Cumulative contexts ever removed from the live map (Q02
    /// no-admission proof): finalize, lease eviction, capacity reclaim.
    pub fn total_contexts_removed(&self) -> u64 {
        self.total_contexts_removed.load(Ordering::SeqCst)
    }

    /// Run `f` against the mutable context for `id`, touching its lease.
    ///
    /// Intentionally `async` even though it only touches the `DashMap`: this is
    /// the per-RPC accessor with 60+ call sites, and keeping it `async` keeps a
    /// uniform awaited-accessor shape across the manager (alongside the RwLock-
    /// backed slot accessors) and preserves room to await inside later without a
    /// call-site-wide churn. The empty future is zero-cost (L5).
    pub async fn get_context<F, R>(&self, id: &ClientContextId, f: F) -> Option<R>
    where
        F: FnOnce(&mut LogicalClientInstance) -> R,
    {
        // DashMap::get_mut returns a per-shard guard, so concurrent
        // RPCs touching different contexts don't serialize.
        self.contexts.get_mut(id).map(|mut ctx| {
            ctx.touch();
            f(ctx.value_mut())
        })
    }

    /// Record that `id` holds logical login for `slot` (W1-L13-17).
    /// Called after every production `login_state` insert. Idempotent.
    pub(crate) fn note_login_acquired(&self, id: &ClientContextId, slot: BackendSlotId) {
        self.slot_login_holders.entry(slot).or_default().insert(id.clone());
    }

    /// Snapshot the current holder ids for `slot` (W1-L13-17). Split out
    /// so the map read guard is confined to this call: callers
    /// live-verify candidates and prune stale ids afterwards, and
    /// pruning takes index write locks that would self-deadlock against
    /// a still-held read guard on the same shard. (A named guard binding
    /// in the caller body hung exactly that way; keep this split.)
    fn slot_login_holder_ids(&self, slot: BackendSlotId) -> Option<Vec<ClientContextId>> {
        self.slot_login_holders.get(&slot).map(|holders| holders.iter().cloned().collect())
    }

    /// Drop `id` from `slot`'s holder set (W1-L13-17). Called after every
    /// production `login_state` removal and at every context-removal
    /// site. Idempotent; vacated sets are dropped to bound memory.
    pub(crate) fn note_login_released(&self, id: &ClientContextId, slot: BackendSlotId) {
        self.slot_login_holders.entry(slot).and_modify(|holders| {
            holders.remove(id);
        });
        self.slot_login_holders.remove_if(&slot, |_, holders| holders.is_empty());
    }

    /// First logical login state held for `slot` by a context other than
    /// `excluded_id` — the login fast path (W1-L13-17).
    ///
    /// Consults the per-slot holder index instead of scanning all
    /// contexts, so login costs O(holders) rather than O(contexts)
    /// under the per-slot login lock. Candidates are live-verified: an
    /// id whose context is gone or no longer holds the slot is skipped
    /// and pruned. A missed holder only costs a backend round-trip —
    /// the F-01 reconcile rechecks holderlessness with the
    /// authoritative full scan before any logout+retry.
    pub fn first_login_state_for_slot_excluding(
        &self,
        slot: BackendSlotId,
        excluded_id: &ClientContextId,
    ) -> Option<LoginState> {
        let candidates: Vec<ClientContextId> = self.slot_login_holder_ids(slot)?;
        let mut stale = Vec::new();
        for id in candidates {
            match self.contexts.get(&id).and_then(|ctx| ctx.login_state.get(&slot).copied()) {
                // Live holder: return it unless it is the excluded id.
                // (The excluded id is still verified so a stale entry
                // for it is pruned like any other.)
                Some(state) if &id != excluded_id => return Some(state),
                Some(_) => {}
                None => stale.push(id),
            }
        }
        for id in stale {
            self.note_login_released(&id, slot);
        }
        None
    }

    /// Authoritative full-scan variant of
    /// [`Self::first_login_state_for_slot_excluding`]: visits every live
    /// context regardless of the holder index. Used where a missed
    /// holder would be incorrect rather than merely slow — logout,
    /// teardown planning, and the last-holder recheck.
    pub fn first_login_state_for_slot_excluding_authoritative(
        &self,
        slot: BackendSlotId,
        excluded_id: &ClientContextId,
    ) -> Option<LoginState> {
        self.contexts.iter().find_map(|ctx| {
            if ctx.key() == excluded_id { None } else { ctx.login_state.get(&slot).copied() }
        })
    }

    /// Begin a backend operation for `id`: bump its in-flight counter and return
    /// a guard. While the guard lives the context is NOT evicted even past the
    /// lease, so a single long backend call (DH/RSA keygen, slow-HSM op) is never
    /// reaped MID-CALL. On drop the guard decrements the counter and refreshes
    /// `last_active` so a long op that just finished isn't evicted before the
    /// client's next call. Returns `None` when the context doesn't exist — the
    /// caller then errors out normally and no guard is needed.
    /// Like [`begin_operation`](Self::begin_operation) but enforces a
    /// per-context in-flight cap (M2): `Ok(Some(guard))` when the context exists
    /// and is under `max_in_flight`, `Ok(None)` when the context is gone (the
    /// handler then returns the right CK_RV), and `Err(())` when the context is
    /// at its cap (the caller should reject the request so one client cannot
    /// monopolise the shared backend-call budget).
    ///
    /// `pub(crate)`: a crate-internal helper, so the `Err(())` at-capacity signal
    /// needs no richer error type (it would otherwise trip `result_unit_err`).
    pub(crate) fn begin_operation_capped(
        self: &Arc<Self>,
        id: &ClientContextId,
        max_in_flight: i64,
    ) -> Result<Option<OperationGuard>, ()> {
        let counter = {
            let Some(entry) = self.contexts.get(id) else { return Ok(None) };
            // Reserve a slot with a CAS so the cap is exact even under concurrent
            // reservations on the same context (all under this shard read lock).
            loop {
                let current = entry.in_flight.load(Ordering::Relaxed);
                if max_in_flight > 0 && current >= max_in_flight {
                    return Err(());
                }
                if entry
                    .in_flight
                    .compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    break;
                }
            }
            entry.in_flight.clone()
        };
        Ok(Some(OperationGuard::new(Arc::clone(self), id.clone(), counter)))
    }

    pub fn begin_operation(self: &Arc<Self>, id: &ClientContextId) -> Option<OperationGuard> {
        // Increment in_flight WHILE holding the shard lock (the `get` guard), so
        // the eviction path's `remove_if` — which takes the shard write lock and
        // is therefore mutually exclusive with this read lock — cannot observe
        // in_flight==0 and reap this context between the read and the increment
        // (L10). The Arc is cloned for the guard before the lock is released.
        let counter = {
            let entry = self.contexts.get(id)?;
            entry.in_flight.fetch_add(1, Ordering::Relaxed);
            entry.in_flight.clone()
        };
        Some(OperationGuard::new(Arc::clone(self), id.clone(), counter))
    }

    // Not `async`: a DashMap read needs no `.await` (L5).
    pub fn context_identity(&self, id: &ClientContextId) -> Option<String> {
        self.contexts.get(id).and_then(|ctx| ctx.authenticated_identity.clone())
    }

    /// Atomically check the per-principal session quota and reserve one
    /// slot when under `max` (W1-L6-04). Returns `None` (at cap) or
    /// `Some(reservation)`; the reservation counts toward the cap until
    /// dropped. `open_session` drops it once the session registers (the
    /// live count then covers it) or when the open fails — every return
    /// path releases, so the cap cannot leak.
    ///
    /// Lock order: quota mutex OUTER, contexts-DashMap shard guards INNER
    /// (transient). Never call while holding a contexts guard.
    ///
    /// Not `async`: mutex + DashMap reads need no `.await` (L5).
    pub(crate) fn try_reserve_session_for_principal(
        &self,
        principal_key: &str,
        max: usize,
    ) -> Option<SessionQuotaReservation> {
        let mut reservations =
            self.session_quota_reservations.lock().unwrap_or_else(|e| e.into_inner());
        let live = self.session_count_for_principal(principal_key);
        let outstanding = reservations.get(principal_key).copied().unwrap_or(0);
        if live + outstanding >= max {
            return None;
        }
        *reservations.entry(principal_key.to_owned()).or_insert(0) += 1;
        Some(SessionQuotaReservation {
            reservations: Arc::clone(&self.session_quota_reservations),
            principal: principal_key.to_owned(),
        })
    }

    /// Outstanding (not yet registered-or-released) session-quota
    /// reservations for `principal_key`. Test-only observer for the Q16
    /// quota accounting — admits no session and reserves nothing; quota
    /// callers must still use
    /// [`Self::try_reserve_session_for_principal`].
    ///
    /// Not `async`: mutex + HashMap reads need no `.await` (L5).
    #[cfg(test)]
    pub(crate) fn outstanding_session_reservations_for_principal(
        &self,
        principal_key: &str,
    ) -> usize {
        self.session_quota_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(principal_key)
            .copied()
            .unwrap_or(0)
    }

    /// Sum of open sessions across ALL contexts attributable to
    /// `principal_key`. A context matches when ANY of its keys equals the
    /// requested one: its `authenticated_identity` when set, its recorded
    /// peer IP ([`LogicalClientInstance::last_peer_ip`], W1-L7-02), or its
    /// context-id string. Match-any (rather than a single derived key)
    /// keeps peer-keyed quotas whole: live sessions always count under
    /// the peer key even for mixed-transport contexts, and counting a
    /// session under several keys is conservative (fail-closed for
    /// quotas). Peerless/identity-bound counting is unchanged.
    ///
    /// Counts LIVE sessions only; in-flight opens hold
    /// [`SessionQuotaReservation`]s which count toward the same cap (W1-L6-04).
    /// Quota callers must use [`Self::try_reserve_session_for_principal`],
    /// not a bare read of this count (check-then-act races the cap).
    ///
    /// Not `async`: iterates the DashMap with shared shard guards, no await
    /// needed (L5).
    pub fn session_count_for_principal(&self, principal_key: &str) -> usize {
        self.contexts
            .iter()
            .map(|entry| {
                let ctx = entry.value();
                let identity_match = ctx.authenticated_identity.as_deref() == Some(principal_key);
                let peer_match = ctx.last_peer_ip.is_some_and(|ip| ip.to_string() == principal_key);
                let id_match = entry.key().0.as_str() == principal_key;
                if identity_match || peer_match || id_match { ctx.session_slots.len() } else { 0 }
            })
            .sum()
    }

    // Not `async`: a DashMap remove needs no `.await` (L5).
    pub fn remove_context(&self, id: &ClientContextId) -> Option<LogicalClientInstance> {
        let removed = self.contexts.remove(id).map(|(_k, v)| v);
        if let Some(ref ctx) = removed {
            // W1-L13-17: purge holder-index entries with the context.
            for slot in ctx.login_state.keys() {
                self.note_login_released(id, *slot);
            }
            self.total_contexts_removed.fetch_add(1, Ordering::SeqCst);
        }
        removed
    }

    /// Remove `id` only when no FOREIGN backend operation is in flight
    /// (W1-L6-02): the check + remove are atomic under the DashMap shard
    /// write lock (same TOCTOU discipline as eviction's `remove_if`), so a
    /// concurrent op that began before the removal is never cut off
    /// mid-backend-call — `begin_operation` increments under the shard read
    /// lock, which is mutually exclusive with this write lock.
    ///
    /// `own_guards` is the number of in-flight guards held by the caller
    /// itself (finalize holds exactly one via dispatch scoping): removal
    /// proceeds when `in_flight <= own_guards`.
    ///
    /// Lock order: contexts-DashMap shard lock only, held transiently;
    /// never acquire any other lock (quota mutex, slot login locks) while
    /// holding it, and never call this while holding one.
    ///
    /// Not `async`: a DashMap predicate-remove needs no `.await` (L5).
    pub fn remove_context_if_idle(
        &self,
        id: &ClientContextId,
        own_guards: i64,
    ) -> RemoveIfIdleOutcome {
        if let Some((_, ctx)) = self
            .contexts
            .remove_if(id, |_, ctx| ctx.in_flight.load(Ordering::Relaxed) <= own_guards)
        {
            self.total_contexts_removed.fetch_add(1, Ordering::SeqCst);
            return RemoveIfIdleOutcome::Removed(Box::new(ctx));
        }
        if self.contexts.contains_key(id) {
            // Still present: the predicate refused it, so a foreign op is
            // in flight. (A concurrent remover winning the race reports
            // Missing instead — equally correct for the caller.)
            RemoveIfIdleOutcome::Busy
        } else {
            RemoveIfIdleOutcome::Missing
        }
    }

    /// True when any live context holds logical login for `slot`.
    pub fn any_login_state_for_slot(&self, slot: BackendSlotId) -> bool {
        self.contexts.iter().any(|entry| entry.value().login_state.contains_key(&slot))
    }

    /// T20 (D6(1) refinement): true when any live context OTHER than
    /// `exclude` holds a logical login on `slot`. Authoritative scan for
    /// the private gates: a logged-out context may forward private ops
    /// only when no other tenant holds the slot login (the backend is
    /// then truly logged out, so its verdict is unpolluted); while
    /// another tenant holds it, forwarding would ride their backend
    /// login, so the gates refuse. Deliberately NOT the lossy holder
    /// index — a missed holder here would forward onto a held login.
    pub fn other_login_state_for_slot(
        &self,
        slot: BackendSlotId,
        exclude: &ClientContextId,
    ) -> bool {
        self.contexts
            .iter()
            .any(|entry| entry.key() != exclude && entry.value().login_state.contains_key(&slot))
    }

    /// True when any live context's session map still references `handle`
    /// (active or mid-close). The D9 refcount check: a departing context's
    /// backend session is closed only when this returns false.
    pub fn backend_session_referenced_by_live_context(&self, handle: BackendHandle) -> bool {
        self.contexts.iter().any(|entry| entry.value().session_handles.references_backend(handle))
    }

    /// Any currently resolvable (non-suspended) backend session on `slot`
    /// across all live contexts — a carrier for last-holder logout (D6(2)/D9).
    pub fn any_active_backend_session_for_slot(&self, slot: BackendSlotId) -> Option<u64> {
        self.contexts.iter().find_map(|entry| {
            let ctx = entry.value();
            ctx.session_slots
                .iter()
                .find(|(_, s)| **s == slot)
                .and_then(|(vh, _)| ctx.session_handles.resolve(*vh).map(|b| b.0))
        })
    }

    /// Compute the teardown plan for an already-removed context and clear its
    /// maps. Every removal site (finalize, lease eviction) MUST route teardown
    /// through here so backend sessions are reaped only when unreferenced by
    /// live contexts and the backend login is released exactly on
    /// last-context-out (D6(2)/D9 shared tenancy model).
    pub fn plan_removed_context_teardown(
        &self,
        departed: &mut LogicalClientInstance,
    ) -> ContextTeardownPlan {
        let sessions_to_close: Vec<u64> = departed
            .session_handles
            .backend_handles()
            .map(|b| b.0)
            .filter(|h| !self.backend_session_referenced_by_live_context(BackendHandle(*h)))
            .collect();
        let mut slot_logouts = Vec::new();
        for (slot, login) in
            departed.login_state.iter().map(|(slot, login)| (*slot, *login)).collect::<Vec<_>>()
        {
            if self.first_login_state_for_slot_excluding_authoritative(slot, &departed.id).is_some()
            {
                continue;
            }
            // Last holder out: prefer one of the departed context's own still-
            // open sessions on this slot as the logout carrier, else any live
            // session. None at all means the token already auto-logged-out
            // with its last session close — nothing to do.
            let carrier = departed
                .session_slots
                .iter()
                .filter(|(_, s)| **s == slot)
                .filter_map(|(vh, _)| departed.session_handles.resolve(*vh))
                .map(|b| b.0)
                .next()
                .or_else(|| self.any_active_backend_session_for_slot(slot));
            if let Some(via_session) = carrier {
                slot_logouts.push(SlotLogout { slot, via_session, login });
            }
        }
        // W1-L13-17: purge the departed context's slots from the holder
        // index (it is already out of the live map; live verification
        // absorbs any race with a concurrent indexed scan).
        for slot in departed.login_state.keys() {
            self.note_login_released(&departed.id, *slot);
        }
        let _ = departed.teardown();
        ContextTeardownPlan { sessions_to_close, slot_logouts }
    }

    /// Attempt one last-holder backend logout on `slot` (D6(2)/D9): when no
    /// live context holds logical login — rechecked under the per-slot login
    /// lock — release the shared backend login via a still-open session, so
    /// the next login PIN-verifies against a logged-out token.
    ///
    /// Best-effort, never blocks: when the slot lock is contended its holder
    /// is actively establishing login consistency (a login inserting a holder,
    /// a logout releasing one, or another teardown). Every skip/failure warns
    /// (F-01 observability): a skipped logout leaves the backend logged in
    /// with no holder, which the next login reconciles (one backend logout +
    /// a single retry — see `login`). `None` carrier falls back to any live
    /// session; with no open session at all a transient carrier is opened
    /// for the logout (Q01) instead of assuming auto-logout. A carrier that
    /// raced shut is retried once via a live session; every other outcome
    /// ends the attempt.
    ///
    /// Returns `true` only when this call released the backend login.
    /// Callers run this only after their closes settle, so a retained
    /// logical login (transient close failure) no-ops here and the native
    /// login survives with it — never log out before the outcome is known.
    ///
    /// `departed_login` is the logical login the caller just dropped for
    /// the slot: when no live carrier survives, the transient carrier
    /// opens read-write for an SO login and read-only otherwise (Q01-P1).
    pub async fn backend_logout_if_last_holder_out(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        slot: BackendSlotId,
        preferred_session: Option<u64>,
        departed_login: LoginState,
    ) -> bool {
        self.backend_logout_if_last_holder_out_inner(
            backend,
            slot,
            preferred_session,
            departed_login,
            TEARDOWN_BACKEND_TIMEOUT,
        )
        .await
    }

    async fn backend_logout_if_last_holder_out_inner(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        slot: BackendSlotId,
        preferred_session: Option<u64>,
        departed_login: LoginState,
        timeout: Duration,
    ) -> bool {
        // Fast path without the lock: observing any live holder means no logout.
        if self.slot_login_held(slot) {
            return false;
        }
        let lock = self.slot_login_lock(slot);
        // Owned guard (Q01-P1): the transient-carrier path moves it into
        // the blocking closure, so slot serialization survives caller
        // timeout/cancellation through actual native completion — a late
        // carrier logout can never steal a login minted after the timeout.
        // The live-carrier path below just holds it across its spawns.
        let Ok(guard) = lock.try_lock_owned() else {
            tracing::warn!(
                slot = slot.0.0,
                "last-holder backend logout skipped: slot login lock contended"
            );
            return false;
        };
        // Recheck under the lock: a fresh login may have landed since the fast
        // path. The lock serializes this recheck+logout against every login's
        // scan+insert, so a concurrent login is never stolen.
        if self.slot_login_held(slot) {
            return false;
        }
        let live = self.any_active_backend_session_for_slot(slot);
        let mut carriers = Vec::with_capacity(2);
        if let Some(via) = preferred_session {
            carriers.push(via);
        }
        if let Some(via) = live
            && Some(via) != preferred_session
        {
            carriers.push(via);
        }
        if carriers.is_empty() {
            // Q01: no live session survived to carry the logout (the
            // closes settled first, so the close path lends no carrier).
            // Open a transient session for the logout instead of assuming
            // the token auto-logged-out. The owned serialization guard
            // moves into the carrier closure with it, so a concurrent
            // login is still never stolen — even by a late completion
            // after caller timeout/cancellation.
            return self
                .last_holder_logout_via_transient_carrier(
                    backend,
                    slot,
                    departed_login,
                    guard,
                    timeout,
                )
                .await;
        }
        let _guard = guard;
        for via in carriers {
            let backend = backend.clone();
            // W1-C2-03: route through spawn_backend so a wedged backend
            // times out (breaker slot + stuck accounting included) instead
            // of stalling the caller — eviction or session close — forever.
            let result = crate::server::grpc_service::service_utils::spawn_backend_with_timeout(
                timeout,
                move || backend.logout(CkSessionHandle(via)),
            )
            .await;
            match result {
                Ok(Ok(())) => {
                    self.provider_login_ended(slot);
                    tracing::debug!("last-holder backend logout succeeded");
                    return true;
                }
                Ok(Err(rv)) if rv == CkRv::SESSION_HANDLE_INVALID || rv == CkRv::SESSION_CLOSED => {
                    continue; // carrier raced shut; try the next candidate
                }
                Ok(Err(rv)) => {
                    tracing::warn!(
                        slot = slot.0.0,
                        rv = rv.0,
                        "last-holder backend logout failed; backend may stay logged in with no holder"
                    );
                    return false;
                }
                Err(status) => {
                    tracing::warn!(
                        slot = slot.0.0,
                        error = %status,
                        "last-holder backend logout spawn failed; backend may stay logged in with no holder"
                    );
                    return false;
                }
            }
        }
        // Every carrier raced shut: same holderless-but-logged-in risk as a
        // failed logout (some tokens do not auto-logout on last close).
        tracing::warn!(
            slot = slot.0.0,
            "last-holder backend logout skipped: all carriers raced shut"
        );
        false
    }

    /// Whether any live context holds logical login for `slot` (Q01: the
    /// last-holder check runs only after closes settle, so no exclusion for
    /// a departing context's own login remains — a retained login after a
    /// transient close failure must no-op the logout).
    fn slot_login_held(&self, slot: BackendSlotId) -> bool {
        self.any_login_state_for_slot(slot)
    }

    /// Q01 transient-carrier logout: open a throwaway session, release
    /// the backend login through it, and close it again. The caller must
    /// observe no live holder and pass its owned slot-login guard.
    /// Best-effort like every other outcome here: failures warn (F-01) and
    /// the next login reconciles. Returns `true` only when this call
    /// released the backend login.
    ///
    /// The carrier opens read-write when releasing an SO login (Q01-P1:
    /// PKCS#11 defines no "R/O SO Functions" state, so a read-only open
    /// while the SO is logged in is not portable) and read-only otherwise.
    ///
    /// Q01-P1 completion ownership: the whole open→logout→close sequence
    /// runs inside ONE blocking closure owning the carrier handle, the
    /// slot-login serialization guard, and the cleanup ledger. The
    /// blocking task always runs to true native completion, so a caller
    /// timeout/cancellation only changes what the caller observes (it
    /// reports unreleased) — it cannot orphan the handle, drop
    /// serialization early (a late logout stealing a fresh login), or
    /// lose the unresolved-cleanup record. A wedged backend therefore
    /// pins this slot's login serialization until it unsticks; login and
    /// close refuse boundedly (GENERAL_ERROR) meanwhile instead of
    /// queueing.
    async fn last_holder_logout_via_transient_carrier(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        slot: BackendSlotId,
        departed_login: LoginState,
        serialization: OwnedMutexGuard<()>,
        timeout: Duration,
    ) -> bool {
        let carrier_flags = if departed_login == LoginState::So {
            CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION
        } else {
            CkSessionFlags::SERIAL_SESSION
        };
        let ledger = Arc::clone(&self.carrier_cleanup_ledger);
        let carrier = backend.clone();
        let outcome = crate::server::grpc_service::service_utils::spawn_backend_with_timeout(
            timeout,
            move || {
                let _serialization = serialization;
                let temp = match carrier.open_session(slot.0, carrier_flags) {
                    Ok(handle) => handle,
                    Err(rv) => return Ok(TransientCarrierOutcome::OpenFailed(rv)),
                };
                // F3: arm the unwind record now that a native handle
                // exists. A panic in the logout or close below unwinds
                // past the ledger push; the guard records the ownership
                // gap (`rv: None` — no RV was produced) instead of
                // losing it.
                let mut unwind_guard =
                    UnresolvedCarrierGuard::armed(Arc::clone(&ledger), slot, temp.0);
                let logout = carrier.logout(temp);
                let close = carrier.close_session(temp);
                // The close returned (either outcome), so the unwind
                // record no longer applies — disarm before the failure
                // push below to avoid a double record.
                unwind_guard.disarm();
                if let Err(rv) = close {
                    // The stray session stays open AND recorded — the
                    // record lands from inside completion ownership, so
                    // even a caller timeout/cancellation cannot lose it.
                    tracing::warn!(
                        slot = slot.0.0,
                        rv = rv.0,
                        "transient logout carrier close failed; the stray session stays open"
                    );
                    ledger
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(UnresolvedCarrierCleanup { slot, session: temp.0, rv: Some(rv) });
                }
                Ok(TransientCarrierOutcome::Settled { logout })
            },
        )
        .await;
        match outcome {
            Ok(Ok(TransientCarrierOutcome::Settled { logout: Ok(()) })) => {
                self.provider_login_ended(slot);
                tracing::debug!("last-holder backend logout succeeded");
                true
            }
            Ok(Ok(TransientCarrierOutcome::Settled { logout: Err(rv) })) => {
                tracing::warn!(
                    slot = slot.0.0,
                    rv = rv.0,
                    "last-holder backend logout failed; backend may stay logged in with no holder"
                );
                false
            }
            Ok(Ok(TransientCarrierOutcome::OpenFailed(rv))) => {
                tracing::warn!(
                    slot = slot.0.0,
                    rv = rv.0,
                    "last-holder backend logout skipped: transient carrier open failed"
                );
                false
            }
            // Spawn timeout (proxy FUNCTION_FAILED) or breaker refusal
            // (HOST_MEMORY): the closure still runs to native completion
            // detached — report unreleased and let the next login
            // reconcile, exactly like every other best-effort outcome.
            Ok(Err(rv)) => {
                tracing::warn!(
                    slot = slot.0.0,
                    rv = rv.0,
                    "last-holder backend logout unobserved (timeout or refusal); \
                     completion continues detached and the next login reconciles"
                );
                false
            }
            Err(status) => {
                tracing::warn!(
                    slot = slot.0.0,
                    error = %status,
                    "last-holder backend logout spawn failed; backend may stay logged in with no holder"
                );
                false
            }
        }
    }

    /// Execute teardown plans: all last-holder logouts first (each rechecked
    /// under its slot lock, so no live tenant is disturbed), then all session
    /// closes. Logouts are deduplicated by slot across plans.
    pub async fn execute_teardown_plans(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        plans: Vec<ContextTeardownPlan>,
    ) {
        self.execute_teardown_plans_with_timeout(backend, plans, TEARDOWN_BACKEND_TIMEOUT).await;
    }

    /// [`Self::execute_teardown_plans`] with an explicit per-call backend
    /// timeout. Tests drive wedged-backend boundedness through this; all
    /// production callers use the default via [`Self::execute_teardown_plans`].
    pub(crate) async fn execute_teardown_plans_with_timeout(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        plans: Vec<ContextTeardownPlan>,
        timeout: Duration,
    ) {
        let mut logouts: HashMap<BackendSlotId, (u64, LoginState)> = HashMap::new();
        let mut closes: Vec<u64> = Vec::new();
        for plan in plans {
            for logout in plan.slot_logouts {
                // An SO departure wins the dedup: its read-write carrier
                // releases either login type, while a read-only carrier
                // might fail to open while the SO is logged in (Q01-P1).
                logouts
                    .entry(logout.slot)
                    .and_modify(|entry| {
                        if logout.login == LoginState::So {
                            *entry = (logout.via_session, logout.login);
                        }
                    })
                    .or_insert((logout.via_session, logout.login));
            }
            closes.extend(plan.sessions_to_close);
        }
        for (slot, (via_session, login)) in logouts {
            self.backend_logout_if_last_holder_out_inner(
                backend,
                slot,
                Some(via_session),
                login,
                timeout,
            )
            .await;
        }
        Self::close_backend_sessions(backend, closes, timeout).await;
    }

    /// Evict expired contexts (called periodically). Returns the contexts
    /// actually removed (a candidate touched concurrently survives and is not
    /// returned). Each removal is planned and executed through the shared
    /// D6(2)/D9 teardown path: refcount-checked session reaping plus
    /// last-holder backend logout.
    pub async fn evict_expired(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
    ) -> Vec<ClientContextId> {
        self.evict_expired_with_timeout(backend, TEARDOWN_BACKEND_TIMEOUT).await
    }

    /// [`Self::evict_expired`] with an explicit per-call backend timeout for
    /// the teardown phase. Tests drive wedged-backend boundedness through
    /// this; the background reaper uses the default via [`Self::evict_expired`].
    pub(crate) async fn evict_expired_with_timeout(
        &self,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        timeout: Duration,
    ) -> Vec<ClientContextId> {
        let now = Instant::now();
        let expired = self.collect_expired_context_ids(now);
        let mut evicted = Vec::with_capacity(expired.len());
        let mut plans = Vec::with_capacity(expired.len());
        for id in &expired {
            // Re-check expiry and remove ATOMICALLY under the per-shard write
            // lock: `remove_if` evaluates the predicate while holding the lock,
            // so a context touched (last_active bumped) or that started an
            // operation (in_flight incremented under the read lock) since the
            // best-effort first scan is not evicted on stale data — closing the
            // get-then-remove TOCTOU (L10). The first scan is just a cheap
            // candidate filter. Sequential remove-then-plan keeps multi-expire
            // login accounting exact: an earlier plan still sees a later
            // candidate as a live holder.
            if let Some((_, mut ctx)) =
                self.contexts.remove_if(id, |_, ctx| self.is_reapable(ctx, now))
            {
                evicted.push(id.clone());
                self.total_contexts_removed.fetch_add(1, Ordering::SeqCst);
                plans.push(self.plan_removed_context_teardown(&mut ctx));
            }
        }
        self.execute_teardown_plans_with_timeout(backend, plans, timeout).await;
        evicted
    }

    /// A context is reapable when it has no backend operation in flight
    /// (a long in-flight op must never be evicted mid-call — that is the
    /// whole point of the in-flight counter) AND its lease has expired.
    ///
    /// D4: a context holding open backend sessions on a live connection is
    /// additionally exempt until it has been idle for the cap
    /// (`MAX_CONTEXT_IDLE`) — it is live work sitting
    /// idle between calls, and reaping it would kill its sessions. Past
    /// the cap it is reapable again, bounding the exemption. A lost
    /// connection ends the exemption but not the lease: it does not prove
    /// the owner is gone, because a client reconnects on its next call, so
    /// the sessions must still be there. This mirrors
    /// the admission capacity path's refusal (M4), which still never
    /// drops a session-holding context at any age (it has no backend
    /// handle to close sessions with).
    fn is_reapable(&self, ctx: &LogicalClientInstance, now: Instant) -> bool {
        if ctx.in_flight.load(Ordering::Relaxed) != 0 {
            return false;
        }
        let idle = now.duration_since(ctx.last_active);
        idle > self.lease_duration
            && (!ctx.has_open_backend_sessions()
                || ctx.is_transport_dead()
                || idle > self.max_context_idle)
    }

    fn collect_expired_context_ids(&self, now: Instant) -> Vec<ClientContextId> {
        self.contexts
            .iter()
            .filter(|entry| self.is_reapable(entry.value(), now))
            .map(|entry| entry.key().clone())
            .collect()
    }

    async fn close_backend_sessions(
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        backend_sessions: Vec<u64>,
        timeout: Duration,
    ) {
        // W1-C2-03: one bounded spawn_backend call per session (not one
        // unbounded batch) so a wedged backend stalls reaping by at most
        // `timeout` per session while a slow-but-live backend still drains.
        // Best-effort: every outcome is ignored — teardown must not fail.
        for handle in backend_sessions {
            let backend = backend.clone();
            let _ = crate::server::grpc_service::service_utils::spawn_backend_with_timeout(
                timeout,
                move || {
                    let _ = backend.close_session(CkSessionHandle(handle));
                    Ok(())
                },
            )
            .await;
        }
    }
}

/// Per-call backend timeout for context-teardown work (W1-C2-03): session
/// closes and last-holder logouts during eviction/finalize. Teardown is
/// best-effort background reaping, so it gets a shorter bound than the
/// data-plane `proxy.request_timeout_secs` default — a wedged backend must
/// not stall lease reaping (or session close) beyond this per call.
const TEARDOWN_BACKEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest a context may sit idle while it holds open backend sessions:
/// 24h (D4). `evict_expired` exempts such contexts from the lease — they
/// are live work between calls — and this bounds the exemption, so an
/// abandoned one cannot leak forever.
const MAX_CONTEXT_IDLE: Duration = Duration::from_secs(24 * 60 * 60);

#[cfg(test)]
mod tests;
