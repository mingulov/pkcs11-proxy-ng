use crate::server::slot_map::{BackendSlotId, VirtualSlotId};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::sync::{mpsc, oneshot};
use tonic::{Response, Status};
use tracing::Instrument as _;

use pkcs11_proxy_ng_types::*;

use super::super::auth::identity::AuthenticatedIdentity;
use super::super::context_manager::{
    ClientContextId, ContextManager, CreatedObject, LoginState, OperationGuard,
};
use super::super::handle_map::{BackendHandle, Moment, VirtualHandle};
use super::HandlerContext;
#[cfg(unix)]
use crate::server::separate::Notes;

mod exact_completion;
pub(super) use exact_completion::{ExactCompletion, spawn_backend_exact};

#[cfg(test)]
mod backend_diagnostics_tests;

/// Global backend-call budget shared by all tenants (W1-L15-30): one noisy
/// tenant can fill the budget and trip `CKR_HOST_MEMORY` for co-tenants.
/// Accepted blast radius (ADR-0012): per-context (M2) and per-connection
/// (W1-L7-28) quarter-budget caps bound a single tenant, and stuck slots free
/// when the backend returns; per-tenant backend partitioning is out of scope.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static BACKEND_TIMEOUT: OnceLock<Duration> = OnceLock::new();
static MAX_BACKEND_CALLS: OnceLock<usize> = OnceLock::new();
static LOGIN_LOCK_TIMEOUT: OnceLock<Duration> = OnceLock::new();
static HEALTH_EVENT_TX: OnceLock<mpsc::Sender<BackendHealthEvent>> = OnceLock::new();
/// In-flight backend calls per TCP peer address (W1-L7-28): the
/// per-connection admission budget under the global `IN_FLIGHT`
/// breaker. Entries are removed when their count drains to zero, so
/// the table stays bounded by the number of connections with
/// in-flight backend calls.
static PEER_IN_FLIGHT: LazyLock<DashMap<SocketAddr, Arc<AtomicUsize>>> =
    LazyLock::new(DashMap::new);

tokio::task_local! {
    static CONTEXT_OPERATION_GUARD: Option<OperationGuard>;
}

tokio::task_local! {
    /// This request's TCP peer address (W1-L7-28), published by
    /// `run_context_scoped` from `request.remote_addr()`. `None` on UDS
    /// (no peer address) and wherever dispatch did not publish one —
    /// those calls run unadmitted under the global breaker only.
    static CURRENT_PEER: Option<SocketAddr>;
}

/// Scope one already-admitted context operation around a service handler.
/// Backend tasks clone the same guard, so a timeout cannot make the context
/// reapable while its blocking provider call is still running.
pub(super) async fn scope_context_operation<T, F>(guard: Option<OperationGuard>, future: F) -> T
where
    F: Future<Output = T>,
{
    CONTEXT_OPERATION_GUARD.scope(guard, future).await
}

pub(super) fn current_context_operation_guard() -> Option<OperationGuard> {
    CONTEXT_OPERATION_GUARD.try_with(|guard| guard.clone()).ok().flatten()
}

/// Publish this request's peer address around a service handler (W1-L7-28).
pub(super) async fn scope_peer_admission<T, F>(peer: Option<SocketAddr>, future: F) -> T
where
    F: Future<Output = T>,
{
    CURRENT_PEER.scope(peer, future).await
}

pub(super) fn current_peer() -> Option<SocketAddr> {
    CURRENT_PEER.try_with(|peer| *peer).ok().flatten()
}

tokio::task_local! {
    /// Set in [`detached`] calls. It has no owner once the client has given up.
    static CALLER: Weak<()>;
}

/// Whether nobody waits for the answer of this [`detached`] call any longer.
pub(super) fn caller_has_gone() -> bool {
    CALLER.try_with(|caller| caller.strong_count() == 0).unwrap_or(false)
}

/// Run a call in a task of its own, so that it comes to its end although the
/// client gives up (F1). The request's task-locals are published there again.
pub(super) async fn detached<R, F>(call: F) -> Result<Response<R>, Status>
where
    R: Send + 'static,
    F: Future<Output = Result<Response<R>, Status>> + Send + 'static,
{
    let caller = Arc::new(());
    let call = CALLER.scope(Arc::downgrade(&caller), call);
    let call = scope_context_operation(current_context_operation_guard(), call);
    let call = scope_peer_admission(current_peer(), call);
    #[cfg(unix)]
    let call = Notes::scope_as_here(call);
    match tokio::spawn(call.in_current_span()).await {
        Ok(outcome) => outcome,
        Err(error) => Err(Status::internal(format!("detached call failed: {error}"))),
    }
}

/// Derive the per-principal quota key (W1-L7-02), shared by the
/// in-flight guard and the session quota so both caps key identically:
/// the bound transport identity when one is recorded; otherwise the
/// TCP peer IP from [`current_peer`] (published by
/// `run_context_scoped` for every RPC) so N contexts from one peer
/// cannot multiply the opt-in caps; otherwise (UDS / unpublished
/// transport — no IP exists) the context id, as before.
pub(super) fn principal_quota_key(ctx_mgr: &ContextManager, ctx_id: &ClientContextId) -> String {
    if let Some(identity) = ctx_mgr.context_identity(ctx_id) {
        return identity;
    }
    if let Some(peer) = current_peer() {
        return peer.ip().to_string();
    }
    ctx_id.0.clone()
}
/// Tracks whether the LAST sent health event was `Success`. Initialized
/// to `true` because the health-gate task assumes the daemon starts in
/// `SERVING`. Used by [`report_backend_outcome`] to suppress
/// successive `Success` events — the gate only needs the first
/// `Success` after a `Failure` streak to reset its counter, so a
/// per-RPC `Success` push at the data-plane rate is pure noise.
static LAST_SENT_HEALTHY: AtomicBool = AtomicBool::new(true);

/// Outcome reported by [`spawn_backend`] for the health-gating task
/// in `main.rs` to consume. `Success` = backend produced any
/// completed application-level outcome; `Failure` = transport failure
/// (timeout, blocking-pool panic, circuit-breaker trip) or an established
/// provider-down RV (DEVICE_REMOVED/HOST_MEMORY). Exact pre-native rejection
/// emits neither event, so it cannot degrade readiness or signal recovery.
#[derive(Debug, Clone, Copy)]
pub enum BackendHealthEvent {
    Success,
    Failure,
}

/// Called once at server startup to configure the backend guard.
pub fn configure_backend_guard(timeout_secs: u64, max_calls: usize) {
    BACKEND_TIMEOUT.set(Duration::from_secs(timeout_secs)).ok();
    MAX_BACKEND_CALLS.set(max_calls).ok();
}

/// Called once at server startup to configure the per-slot login-lock
/// acquisition timeout (cross-tenant DoS bound).
pub fn configure_login_lock_timeout(secs: u64) {
    LOGIN_LOCK_TIMEOUT.set(Duration::from_secs(secs)).ok();
}

/// Returns the configured login-lock acquisition timeout.
/// Falls back to 10 seconds if `configure_login_lock_timeout` was never called.
pub fn login_lock_timeout() -> Duration {
    *LOGIN_LOCK_TIMEOUT.get().unwrap_or(&Duration::from_secs(10))
}

/// Bounded per-slot login-lock acquisition (W1-L11-07, G2/V11): serialize
/// login/logout on a slot, refusing with `CKR_GENERAL_ERROR` (W1-L3-01:
/// proxy serialization refusal, backend untouched) rather than queueing
/// unboundedly when a slow/wedged backend pins the lock. One acquisition
/// site shared by login and logout; the caller must hold the returned
/// guard across its critical section. `OwnedMutexGuard` (not the borrowed
/// guard) so the lock can be acquired inside this helper.
pub(super) async fn acquire_slot_login_lock(
    ctx_mgr: &Arc<ContextManager>,
    slot: BackendSlotId,
) -> Result<tokio::sync::OwnedMutexGuard<()>, CkRv> {
    let login_guard = ctx_mgr.slot_login_lock(slot);
    match tokio::time::timeout(login_lock_timeout(), login_guard.lock_owned()).await {
        Ok(guard) => Ok(guard),
        Err(_elapsed) => {
            // Another tenant holds the per-slot login lock past the configured
            // bound (slow/wedged backend login on the shared token). Refuse
            // rather than queue unboundedly; CKR_GENERAL_ERROR is a transient
            // proxy-serialization failure the client can retry (W1-L3-01:
            // distinct from the backend DEVICE_ERROR catch-all).
            Err(CkRv::GENERAL_ERROR)
        }
    }
}

/// Wire up the channel that `spawn_backend` uses to report outcomes
/// to the health-gating task. Called once at startup. If never called,
/// backend outcomes are silently dropped — health gating is disabled
/// and `tonic-health` stays at whatever startup last set it to.
pub fn configure_backend_health_events(tx: mpsc::Sender<BackendHealthEvent>) {
    HEALTH_EVENT_TX.set(tx).ok();
}

fn report_backend_outcome(success: bool) {
    let Some(tx) = HEALTH_EVENT_TX.get() else { return };
    // The channel is BOUNDED (L11): use non-blocking try_send from this sync
    // data-plane path. Dropping on a full buffer is safe — Success events are
    // already coalesced to unhealthy->healthy transitions (rare; the buffer is
    // draining by then), and a dropped Failure is harmless because a full buffer
    // already holds far more consecutive failures than the gate's flip threshold.
    if success {
        // Only signal Success on a transition from a previously-unhealthy state:
        // the gate uses it solely to reset its consecutive-failure counter, so
        // repeated successes are noise on every data-plane RPC.
        if !LAST_SENT_HEALTHY.swap(true, Ordering::Relaxed) {
            let _ = tx.try_send(BackendHealthEvent::Success);
        }
    } else {
        LAST_SENT_HEALTHY.store(false, Ordering::Relaxed);
        let _ = tx.try_send(BackendHealthEvent::Failure);
    }
}

pub(super) fn backend_timeout() -> Duration {
    *BACKEND_TIMEOUT.get().unwrap_or(&Duration::from_secs(30))
}

fn max_concurrent_backend_calls() -> usize {
    *MAX_BACKEND_CALLS.get().unwrap_or(&200)
}

/// Per-context in-flight cap: a quarter of the global backend-call budget (at
/// least 1). Under the global circuit breaker, this stops a single noisy logical
/// client from draining the whole budget and tipping every other tenant into
/// HOST_MEMORY (M2). Scales with the configured global limit.
pub(super) fn per_context_max_in_flight() -> usize {
    (max_concurrent_backend_calls() / 4).max(1)
}

/// Per-connection in-flight cap (W1-L7-28): a quarter of the global
/// backend-call budget (at least 1), mirroring the per-context M2
/// fraction. Under the global circuit breaker, this stops a single
/// connection from draining the whole budget and tipping every other
/// tenant into HOST_MEMORY. Scales with the configured global limit.
pub(super) fn per_connection_max_in_flight() -> usize {
    (max_concurrent_backend_calls() / 4).max(1)
}

/// Number of live per-peer admission entries (W1-L7-28 tests only).
#[cfg(test)]
pub(super) fn peer_admission_table_size_for_test() -> usize {
    PEER_IN_FLIGHT.len()
}

/// Current number of in-flight backend calls (for health checks / metrics).
pub fn backend_in_flight() -> usize {
    IN_FLIGHT.load(Ordering::Relaxed)
}

/// Calls that outlived their timeout and have not yet returned from the
/// backend — the "token wedged" signal, as opposed to plain overload
/// (see `backend_in_flight`). Incremented when a call's timeout fires;
/// decremented if/when the stuck FFI call finally returns.
static STUCK_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Current number of timed-out-but-still-running backend calls.
pub fn stuck_backend_calls() -> usize {
    STUCK_CALLS.load(Ordering::Relaxed)
}

/// Whether the global circuit breaker is refusing new calls right now.
pub(crate) fn backend_breaker_open() -> bool {
    breaker_open(backend_in_flight(), max_concurrent_backend_calls())
}

/// Pure: the breaker has no latch, it refuses exactly while the budget is full.
fn breaker_open(in_flight: usize, max_calls: usize) -> bool {
    in_flight >= max_calls
}

pub(super) async fn spawn_task<T, F>(operation: F) -> Result<T, Status>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    // Blocking workers do not inherit the async request's tracing context.
    // Keep both the span and its dispatcher alive after timeout/cancellation;
    // entering a span alone would lose events with a thread-local subscriber.
    let span = tracing::Span::current();
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || span.in_scope(operation))
    })
    .await
    .map_err(|error| Status::internal(format!("spawn_blocking panic: {error}")))
}

/// RAII guard that decrements an in-flight backend-call counter on drop.
///
/// This ensures the counter is decremented even if the gRPC handler's Future
/// is cancelled by tonic's server-level timeout. Without this guard, a race
/// between tonic's timeout and `spawn_backend`'s internal timeout can leak
/// IN_FLIGHT counts, eventually latching the circuit breaker.
struct InFlightGuard {
    counter: &'static AtomicUsize,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Exactly-once stuck-call accounting (T08, R-H1).
///
/// A backend call counts as stuck from the timeout branch's publication
/// until the blocking task actually finishes. The old
/// `fetch_add`-then-`store` handshake leaked +1 whenever the FFI
/// returned in between; the timeout and completion sides now rendezvous
/// on one mutex over three states, so every interleaving balances:
///
/// * `Running → TimedOut` (timeout branch): increments the gauge.
/// * `TimedOut → Completed` (task completion guard): decrements it.
/// * `Running → Completed` (fast completion): no gauge movement.
/// * `Completed → Completed` (redundant completion): no-op.
///
/// No backend operation runs under the lock — only the state flip and
/// the gauge update — so this cannot wedge a call. A poisoned mutex
/// (unreachable in practice: the critical section cannot panic)
/// recovers via `into_inner` like the shim's lock helpers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StuckCallState {
    Running,
    TimedOut,
    Completed,
}

struct StuckCallAccounting<'a> {
    gauge: &'a AtomicUsize,
    state: Mutex<StuckCallState>,
}

impl<'a> StuckCallAccounting<'a> {
    fn new(gauge: &'a AtomicUsize) -> Self {
        Self { gauge, state: Mutex::new(StuckCallState::Running) }
    }

    /// Publish the timeout. Returns the gauge value after publication
    /// (the live stuck count for the timeout log line). If the task
    /// already completed (`Running → Completed` won the race), the call
    /// is already accounted and nothing is published.
    fn timeout(&self) -> usize {
        let mut state = self.state.lock().unwrap_or_else(|poison| poison.into_inner());
        if *state == StuckCallState::Running {
            *state = StuckCallState::TimedOut;
            self.gauge.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.gauge.load(Ordering::Relaxed)
        }
    }

    /// Mark the backend call finished. Returns the remaining stuck count
    /// when this call releases a published stuck slot, `None` otherwise.
    /// Idempotent: only the `TimedOut → Completed` transition decrements,
    /// so the gauge can neither leak +1 nor underflow.
    fn complete(&self) -> Option<usize> {
        let mut state = self.state.lock().unwrap_or_else(|poison| poison.into_inner());
        match *state {
            StuckCallState::TimedOut => {
                *state = StuckCallState::Completed;
                Some(self.gauge.fetch_sub(1, Ordering::Relaxed) - 1)
            }
            StuckCallState::Running => {
                *state = StuckCallState::Completed;
                None
            }
            StuckCallState::Completed => None,
        }
    }
}

/// Drops when the blocking task ends — normal return, panic unwind, or
/// post-cancellation completion — releasing exactly one stuck slot iff
/// the timeout branch published one. Caller cancellation alone never
/// touches the gauge: it drops the timeout future (no `timeout()` call)
/// while the task still runs, and the later `complete()` observes
/// `Running → Completed`.
struct StuckCallCompletionGuard<'a> {
    accounting: Arc<StuckCallAccounting<'a>>,
    submitted_at: Instant,
    started_at: Instant,
}

impl Drop for StuckCallCompletionGuard<'_> {
    fn drop(&mut self) {
        let completion = if std::thread::panicking() { "panicked" } else { "returned" };
        // These boundaries cover worker queueing and the whole backend task,
        // including adapter/session locks; they are not native-call timings.
        let backend_queue_ms =
            self.started_at.duration_since(self.submitted_at).as_secs_f64() * 1e3;
        let backend_task_ms = self.started_at.elapsed().as_secs_f64() * 1e3;
        if let Some(remaining) = self.accounting.complete() {
            tracing::info!(
                completion,
                backend_queue_ms,
                backend_task_ms,
                released_stuck_slot = true,
                stuck_calls = remaining,
                "backend task completed"
            );
        } else {
            tracing::debug!(
                completion,
                backend_queue_ms,
                backend_task_ms,
                released_stuck_slot = false,
                "backend task completed"
            );
        }
    }
}

fn try_acquire_backend_call(
    counter: &'static AtomicUsize,
    max_calls: usize,
) -> Option<InFlightGuard> {
    let mut current = counter.load(Ordering::Relaxed);

    loop {
        if current >= max_calls {
            return None;
        }

        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Some(InFlightGuard { counter }),
            Err(actual) => current = actual,
        }
    }
}

/// RAII slot for one peer's admission budget (W1-L7-28). Moved into the
/// blocking task alongside the global [`InFlightGuard`] so the peer slot
/// is held for the TRUE backend-call lifetime; on drop the count
/// decrements and a drained entry is removed (bounded table).
struct PeerAdmissionGuard {
    peer: SocketAddr,
    counter: Arc<AtomicUsize>,
}

impl Drop for PeerAdmissionGuard {
    fn drop(&mut self) {
        let previous = self.counter.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(previous >= 1, "peer admission count must not underflow");
        if previous == 1 {
            // Last slot released: remove the entry so the table cannot
            // grow with stale peers. The predicate re-checks under the
            // shard lock — a racing admission (count back above zero, or
            // a recycled Arc) keeps the entry.
            let mine = Arc::clone(&self.counter);
            PEER_IN_FLIGHT.remove_if(&self.peer, |_, count| {
                Arc::ptr_eq(count, &mine) && count.load(Ordering::Relaxed) == 0
            });
        }
    }
}

/// Admit one backend call for `peer` under `max_in_flight` (W1-L7-28).
/// CAS-exact like the global acquire; `None` when the peer is at cap.
fn try_admit_peer(peer: SocketAddr, max_in_flight: usize) -> Option<PeerAdmissionGuard> {
    let counter =
        PEER_IN_FLIGHT.entry(peer).or_insert_with(|| Arc::new(AtomicUsize::new(0))).clone();
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current >= max_in_flight {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Some(PeerAdmissionGuard { peer, counter }),
            Err(actual) => current = actual,
        }
    }
}

pub(super) async fn spawn_backend<T, F>(operation: F) -> Result<CkResult<T>, Status>
where
    T: Send + 'static,
    F: FnOnce() -> CkResult<T> + Send + 'static,
{
    spawn_backend_core(
        &IN_FLIGHT,
        &STUCK_CALLS,
        backend_timeout(),
        max_concurrent_backend_calls(),
        operation,
    )
    .await
}

/// Testable variant of [`spawn_backend`] with an explicit timeout.  It uses
/// the same breaker/completion machinery; production callers use the
/// configured timeout through `spawn_backend`. Also used by
/// `context_manager` eviction teardown (W1-C2-03) so a wedged backend
/// cannot stall lease reaping.
pub(crate) async fn spawn_backend_with_timeout<T, F>(
    timeout: Duration,
    operation: F,
) -> Result<CkResult<T>, Status>
where
    T: Send + 'static,
    F: FnOnce() -> CkResult<T> + Send + 'static,
{
    spawn_backend_core(&IN_FLIGHT, &STUCK_CALLS, timeout, max_concurrent_backend_calls(), operation)
        .await
}

/// Testable variant of [`spawn_backend_with_timeout`] with explicit
/// breaker/stuck counters. Tests asserting exact stuck deltas must not
/// use the global gauges: concurrent suite tests move them, which makes
/// exact-delta asserts racy (and a failure there can strand a parked
/// backend thread — see the session hang-guard tests).
#[cfg(test)]
pub(super) async fn spawn_backend_with_counters<T, F>(
    counter: &'static AtomicUsize,
    stuck_gauge: &'static AtomicUsize,
    timeout: Duration,
    max_calls: usize,
    operation: F,
) -> Result<CkResult<T>, Status>
where
    T: Send + 'static,
    F: FnOnce() -> CkResult<T> + Send + 'static,
{
    spawn_backend_core(counter, stuck_gauge, timeout, max_calls, operation).await
}

pub(super) async fn spawn_backend_with_optional_timeout<T, F>(
    timeout: Option<Duration>,
    operation: F,
) -> Result<CkResult<T>, Status>
where
    T: Send + 'static,
    F: FnOnce() -> CkResult<T> + Send + 'static,
{
    match timeout {
        Some(timeout) => spawn_backend_with_timeout(timeout, operation).await,
        None => spawn_backend(operation).await,
    }
}

/// Spawn detached settlement work and return a oneshot receiver
/// that fires when it finishes. The work runs in its own task, so
/// cancelling (or dropping) the awaiting caller cannot drop the
/// remaining settlement steps: the caller awaits only the completion
/// signal, never the work itself. Settlement work that touches the
/// backend must route through [`spawn_backend`] (breaker + timeout),
/// which keeps the detached steps breaker-owned exactly like the
/// awaited path. Work runs until it completes or the runtime shuts
/// down (daemon shutdown's native retirement then owns what is left).
pub(super) fn spawn_settlement<F>(work: F) -> oneshot::Receiver<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (done_tx, done_rx) = oneshot::channel();
    tokio::spawn(async move {
        work.await;
        let _ = done_tx.send(());
    });
    done_rx
}

/// Await a [`spawn_settlement`] completion signal. A closed channel
/// without a send means the detached task panicked before finishing
/// — its remaining teardown steps are lost — so log a warning
/// instead of silently treating it as success. Cancellation of the
/// *caller* is unaffected: the detached work itself never depended
/// on this await.
pub(super) async fn await_settlement(settled: oneshot::Receiver<()>) {
    if settled.await.is_err() {
        tracing::warn!(
            "settlement task ended without signalling completion (possible panic); \
             remaining teardown may be incomplete"
        );
    }
}

/// How a late-minted payload retires its native state when the mint's
/// primary result was never consumed (P2-13, generalizing Q16 box 2).
/// Implementations move only plain handle integers — never secret
/// payload — and run inside ordinary [`spawn_backend`].
pub(super) trait LateMintSettlement: Send + 'static {
    /// Short op label for settlement logs (never payload data).
    const LABEL: &'static str;
    /// One representative native handle for log correlation.
    fn log_handle(&self) -> u64;
    /// True when the payload carries no minted handle, so settlement
    /// must not issue any backend call.
    fn is_empty(&self) -> bool {
        false
    }
    /// Bind the session incarnation captured when the owner was
    /// armed (P2-13). Only the detached destroy path consumes it;
    /// payloads without a session-incarnation binding (late session
    /// closes) keep the default no-op.
    fn bind_incarnation(&mut self, _incarnation: Option<u64>) {}
    /// Retire the minted native state through the backend.
    fn settle(self, backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend) -> CkResult<()>;
}

impl LateMintSettlement for CkSessionHandle {
    const LABEL: &'static str = "OpenSession";

    fn log_handle(&self) -> u64 {
        self.0
    }

    fn settle(self, backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend) -> CkResult<()> {
        backend.close_session(self)
    }
}

/// Objects minted by one backend call under `session` (CreateObject,
/// GenerateKey, DeriveKey incl. output-param handles, unwrap, KEM…).
/// Zero handles are dropped at construction: `CK_INVALID_HANDLE`
/// names nothing the provider created for this call.
#[derive(Debug)]
pub(super) struct LateMintedObjects {
    session: CkSessionHandle,
    handles: Vec<CkObjectHandle>,
    /// Per-handle object lifetime captured atomically at mint
    /// time (via `mint_capture`, during the backend call),
    /// parallel to `handles`. `None` for directly constructed
    /// payloads and for handles the backend never reported, in
    /// which case settlement takes the fail-safe lifetime leg (see
    /// `destroy_object_if_bound`): it destroys only against an
    /// equally untracked object.
    lifetimes: Vec<Option<u64>>,
    /// Session incarnation captured when the owner was armed
    /// (P2-13). `None` until the owner binds it at settlement (or
    /// forever for directly constructed payloads), in which case the
    /// destroy falls back to the legacy raw-handle path.
    incarnation: Option<u64>,
}

impl LateMintedObjects {
    pub(super) fn new(
        session: CkSessionHandle,
        handles: impl IntoIterator<Item = CkObjectHandle>,
    ) -> Self {
        let mut kept: Vec<CkObjectHandle> = Vec::new();
        for handle in handles {
            if handle.0 != 0 && !kept.contains(&handle) {
                kept.push(handle);
            }
        }
        let lifetimes = vec![None; kept.len()];
        Self { session, handles: kept, lifetimes, incarnation: None }
    }

    /// Unbound single-handle construction for tests: directly
    /// constructed payloads keep `None` lifetimes (legacy fallback).
    #[cfg(test)]
    pub(super) fn single(session: CkSessionHandle, handle: CkObjectHandle) -> Self {
        Self::new(session, [handle])
    }

    /// Captured construction: build the payload from the
    /// `(handle, lifetime)` pairs a
    /// [`pkcs11_proxy_ng_backend::mint_capture`] capture collected
    /// DURING the mint call (the handler begins the capture on the
    /// minting thread before the backend call, so the pairs are
    /// atomically the mint's own objects — a destroy+recreate
    /// landing after the mint cannot substitute a replacement's
    /// lifetime). Each kept handle takes the lifetime from its
    /// captured pair, else `None` (the backend never reported it:
    /// untracked legacy path for that handle).
    pub(super) fn from_captured(
        session: CkSessionHandle,
        handles: impl IntoIterator<Item = CkObjectHandle>,
        captured: &[(CkObjectHandle, u64)],
    ) -> Self {
        let mut payload = Self::new(session, handles);
        payload.lifetimes = payload
            .handles
            .iter()
            .map(|handle| {
                captured
                    .iter()
                    .find(|(captured_handle, _)| captured_handle == handle)
                    .map(|(_, lifetime)| *lifetime)
            })
            .collect();
        payload
    }
}

impl LateMintSettlement for LateMintedObjects {
    const LABEL: &'static str = "object mint";

    fn log_handle(&self) -> u64 {
        self.handles.first().map_or(0, |handle| handle.0)
    }

    fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    fn bind_incarnation(&mut self, incarnation: Option<u64>) {
        self.incarnation = incarnation;
    }

    fn settle(self, backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend) -> CkResult<()> {
        // Best-effort every handle: one failed destroy must not strand
        // the rest. The first failure is reported for the caller's log.
        // The destroy is incarnation- and object-lifetime-bound
        // (P2-13): it reaches the provider only while the session is
        // still the incarnation captured at arm time AND the object
        // is still the lifetime captured atomically at mint time, so
        // it can never destroy a replacement object minted after the
        // provider recycled the session handle, the object handle, or
        // both — including handle reuse within the same live session.
        let mut first_error = None;
        for (handle, lifetime) in self.handles.into_iter().zip(self.lifetimes) {
            if let Err(rv) =
                backend.destroy_object_if_bound(self.session, handle, self.incarnation, lifetime)
            {
                first_error.get_or_insert(rv);
            }
        }
        match first_error {
            Some(rv) => Err(rv),
            None => Ok(()),
        }
    }
}

/// Narrow completion owner for a single handle-minting backend call
/// (Q16 box 2 for `OpenSession`; P2-13 generalizes the same owner to
/// object mints). A mint handler registers the native handle only
/// after the awaited `spawn_backend` result returns; a caller
/// cancellation or internal timeout before then discards a late
/// `Ok(handle)` with no mapping and no close/destroy — a native
/// orphan that survives service close-all (mapped handles only) and
/// context teardown (mapped handles only) until daemon shutdown.
///
/// The owner holds a `oneshot` copy of the minted payload. The
/// sender moves into the `spawn_backend` closure, which reports its
/// outcome immediately after the backend call returns:
///
/// * Consumed `Ok`: [`Self::disarm`] — ownership transfers to the
///   handler's adoption path (registration into the handle tables;
///   for `OpenSession`, its register/fallback-close settlement),
///   unchanged. Where adoption can fail, handlers leave the owner
///   armed on that failure so the `Drop` settler retires a handle
///   nobody adopted.
/// * `Err(_)` arm: [`Self::settle_on_error`] — a present error copy
///   proves the genuine backend error (the send strictly precedes the
///   primary return) and disarms with zero behavior change; a present
///   success copy is a timeout that raced completion and is settled
///   through the detached settlement; an absent copy proves the
///   worker is still out (the internal timeout shape) and stays
///   armed; a dropped sender (breaker refusal, worker panic) disarms
///   since nothing will arrive.
/// * Still armed at `Drop` (early handler return, future
///   cancellation): a detached settlement task awaits the real
///   completion and settles a late success exactly once through the
///   normal `spawn_backend` (breaker + timeout). Any other late
///   outcome settles nothing — no handle exists, and no blind
///   state-changing call runs on an unknown result.
///
/// The late handle settles here only when no mapping was published for
/// it. Nobody else can name a late session. A late token object can
/// have been found by another client, whose handle then stays mapped
/// (see `context_maps_backend_object`). For object payloads the settlement
/// destroys through the originating session, bound to the session
/// incarnation captured at arm time: the FFI backend's incarnation-
/// checked fence entry (and the mock's simulation of it) admits the
/// destroy only while that incarnation is still live, and refuses
/// without native entry once the session has closed — including
/// when the provider has recycled both the session and object
/// handles for a replacement session and object, which the bare
/// fence alone cannot distinguish because a committed close removes
/// its entry and the next enter creates a fresh one. Only the
/// detached destroy path is incarnation-bound: the adoption path
/// (registration of a consumed `Ok`) and the exact-RV live path run
/// under the live session and are untouched.
pub(super) struct MintCompletionOwner<P: LateMintSettlement> {
    completion: Option<oneshot::Receiver<CkResult<P>>>,
    backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
    runtime: tokio::runtime::Handle,
    /// Session incarnation captured at arm time for object payloads
    /// (P2-13); `None` for session payloads and unbound owners.
    incarnation: Option<u64>,
    /// For object payloads: a search may have returned a late object already, so
    /// cached facts must be dropped when the settlement destroys it.
    context_manager: Option<Arc<ContextManager>>,
    armed_at: Moment,
}

/// Q16 box 2 instantiation (late `OpenSession` results).
pub(super) type OpenSessionCompletionOwner = MintCompletionOwner<CkSessionHandle>;
/// P2-13 instantiation for object-minting handlers.
pub(super) type ObjectMintCompletionOwner = MintCompletionOwner<LateMintedObjects>;

impl<P: LateMintSettlement> MintCompletionOwner<P> {
    /// Arm the owner. The returned sender moves into the
    /// `spawn_backend` closure and reports the backend outcome; the
    /// owner settles it unless disarmed. Must be called inside the
    /// runtime (mint handlers always are).
    pub(super) fn arm(
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
    ) -> (oneshot::Sender<CkResult<P>>, Self) {
        let (tx, rx) = oneshot::channel();
        let owner = Self {
            completion: Some(rx),
            backend: backend.clone(),
            runtime: tokio::runtime::Handle::current(),
            incarnation: None,
            context_manager: None,
            armed_at: Moment::now(),
        };
        (tx, owner)
    }

    /// Arm the owner for a mint on `session`, capturing the session's
    /// live incarnation now (P2-13) so detached settlement can bind
    /// its destroy to this incarnation. Object-mint handlers use this
    /// form; the session form above needs no binding (a late session
    /// close settles a handle nobody else can name).
    pub(super) fn arm_for_session(
        context_manager: &Arc<ContextManager>,
        backend: &Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        session: CkSessionHandle,
    ) -> (oneshot::Sender<CkResult<P>>, Self) {
        let (tx, rx) = oneshot::channel();
        let owner = Self {
            completion: Some(rx),
            backend: backend.clone(),
            runtime: tokio::runtime::Handle::current(),
            incarnation: backend.session_incarnation(session),
            context_manager: Some(Arc::clone(context_manager)),
            armed_at: Moment::now(),
        };
        (tx, owner)
    }

    /// A moment before the backend call.
    pub(super) fn armed_at(&self) -> Moment {
        self.armed_at
    }

    /// Disarm: the primary `Ok(handle)` was consumed into the
    /// register/fallback-close settlement, which now owns it.
    pub(super) fn disarm(&mut self) {
        self.completion = None;
    }

    /// Settle the primary `Err(_)` arm. A reported error copy disarms
    /// (the backend call genuinely returned the error); a reported
    /// success copy is a timeout that raced completion and is settled
    /// here; a still-pending copy keeps the owner armed so `Drop`
    /// spawns the late closer.
    pub(super) fn settle_on_error(&mut self) {
        let Some(rx) = self.completion.as_mut() else {
            return;
        };
        match rx.try_recv() {
            // Genuine backend error: the send strictly precedes the
            // primary return, so the copy is always present here and
            // agrees with it. No handle exists; disarm silently.
            Ok(Err(_)) => self.completion = None,
            // Timeout raced completion: the primary is the synthesized
            // proxy timeout RV, but the worker already reported a real
            // success. `try_recv` consumed the only copy, so the owner
            // takes it here — disarm and settle the known payload
            // through the same detached settlement the `Drop` settler
            // uses. No mapping was (or will be) published for it.
            Ok(Ok(payload)) => {
                self.completion = None;
                Self::spawn_settlement(
                    &self.runtime,
                    self.backend.clone(),
                    payload,
                    self.incarnation,
                    self.context_manager.clone(),
                );
            }
            // Worker still out: the primary is the proxy timeout RV.
            // Stay armed; `Drop` spawns the late closer.
            Err(oneshot::error::TryRecvError::Empty) => {}
            // Sender dropped without reporting: breaker/peer refusal
            // (backend untouched) or worker panic. Nothing will ever
            // arrive; disarm without a compensating call.
            Err(oneshot::error::TryRecvError::Closed) => self.completion = None,
        }
    }

    /// Spawn the detached settlement for a known late payload
    /// (sole ownership: no mapping was published for it). Shared by
    /// the timeout-race arm and the `Drop` settler. Failures log
    /// loudly and keep today's terminal semantics (orphan until
    /// shutdown); they are never retried.
    fn spawn_settlement(
        runtime: &tokio::runtime::Handle,
        backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>,
        payload: P,
        incarnation: Option<u64>,
        context_manager: Option<Arc<ContextManager>>,
    ) {
        let mut payload = payload;
        payload.bind_incarnation(incarnation);
        if payload.is_empty() {
            return;
        }
        let log_handle = payload.log_handle();
        runtime.spawn(async move {
            tracing::debug!(
                op = P::LABEL,
                handle = log_handle,
                "settling late mint result with no consumer"
            );
            let settle = move || {
                let result = payload.settle(&*backend);
                if let Some(context_manager) = context_manager {
                    context_manager.revoke_authz_generation();
                }
                result
            };
            match spawn_backend(settle).await {
                Ok(Ok(())) => {}
                Ok(Err(rv)) => tracing::warn!(
                    op = P::LABEL,
                    handle = log_handle,
                    rv = rv.0,
                    "late mint settlement failed; native state orphaned until shutdown"
                ),
                Err(status) => tracing::warn!(
                    op = P::LABEL,
                    handle = log_handle,
                    status = status.message(),
                    "late mint settlement failed; native state orphaned until shutdown"
                ),
            }
        });
    }
}

impl<P: LateMintSettlement> Drop for MintCompletionOwner<P> {
    fn drop(&mut self) {
        let Some(rx) = self.completion.take() else {
            return;
        };
        // Armed: the primary result was never consumed into the
        // registration arm (early timeout return or caller
        // cancellation). Await the real completion off the handler
        // and settle a late success. The captured `Handle` spawns from
        // any thread without ambient runtime context; if the runtime
        // is already gone (daemon shutdown) the settlement task never
        // polls and shutdown native `Finalize` reaps instead.
        let backend = self.backend.clone();
        let runtime = self.runtime.clone();
        let incarnation = self.incarnation;
        let context_manager = self.context_manager.take();
        self.runtime.spawn(async move {
            // Only a late success settles. A late backend error owns no
            // handle; a dropped sender (worker panic) leaves the outcome
            // unknown, and no blind settlement runs — same terminal
            // semantics as the `Status` path, now explicit.
            if let Ok(Ok(payload)) = rx.await {
                Self::spawn_settlement(&runtime, backend, payload, incarnation, context_manager);
            }
        });
    }
}

/// Timeout/breaker core of [`spawn_backend`], parameterized for tests.
///
/// The in-flight guard travels INTO the blocking task and drops when the
/// FFI call actually returns — not when the caller's timeout fires. A
/// wedged token therefore keeps its breaker slot: accumulated stuck calls
/// trip the breaker (bounding leaked blocking threads at `max_calls`
/// instead of the runtime's thread cap), and if the token later unsticks,
/// the slots free and the daemon self-recovers without a restart.
async fn spawn_backend_core<T, F>(
    counter: &'static AtomicUsize,
    stuck_gauge: &'static AtomicUsize,
    timeout: Duration,
    max_calls: usize,
    operation: F,
) -> Result<CkResult<T>, Status>
where
    T: Send + 'static,
    F: FnOnce() -> CkResult<T> + Send + 'static,
{
    spawn_backend_core_classified(counter, stuck_gauge, timeout, max_calls, operation, |result| {
        Some(classify_backend_outcome(result))
    })
    .await
}

async fn spawn_backend_core_classified<T, F, C>(
    counter: &'static AtomicUsize,
    stuck_gauge: &'static AtomicUsize,
    timeout: Duration,
    max_calls: usize,
    operation: F,
    classify: C,
) -> Result<CkResult<T>, Status>
where
    T: Send + 'static,
    F: FnOnce() -> CkResult<T> + Send + 'static,
    C: FnOnce(&Result<CkResult<T>, Status>) -> Option<bool>,
{
    // Circuit breaker
    let Some(guard) = try_acquire_backend_call(counter, max_calls) else {
        let current = counter.load(Ordering::Relaxed);
        tracing::error!(
            in_flight = current,
            max = max_calls,
            "Backend circuit breaker tripped — too many in-flight calls"
        );
        // A flood of breaker trips means the daemon is overloaded (or the
        // backend is wedged and every slot is held by a stuck call) and
        // downstream traffic should be diverted — count as a failure
        // for the health gate. Caller-visible CKR_HOST_MEMORY (W1-L3-01):
        // the daemon cannot accept more work; the backend was untouched.
        crate::server::resilience::record_breaker_trip();
        report_backend_outcome(false);
        return Ok(Err(CkRv::HOST_MEMORY));
    };
    // W1-L7-28: per-connection admission UNDER the global breaker, after
    // the global slot is held (a peer rejection below drops it again).
    // One connection cannot exhaust the shared budget. Distinct layer
    // from the L6-20 transport knobs (which bound buffering) and the
    // per-context M2 cap (which binds earlier for single-context
    // connections). No health event on rejection: a per-peer trip
    // reflects one noisy client and must not flip daemon readiness (M1).
    let peer_guard = match current_peer() {
        Some(peer) => match try_admit_peer(peer, per_connection_max_in_flight()) {
            Some(guard) => Some(guard),
            None => {
                tracing::warn!(
                    peer = %peer,
                    max = per_connection_max_in_flight(),
                    "per-connection backend-call budget exhausted — rejecting"
                );
                // Same breaker class as the global trip above (W1-L3-01).
                return Ok(Err(CkRv::HOST_MEMORY));
            }
        },
        // UDS / unpublished transport: global breaker only.
        None => None,
    };
    let context_operation_guard = current_context_operation_guard();

    // Exactly-once stuck accounting (T08): the mutex inside serializes
    // the timeout branch below against the task's completion guard, so a
    // return racing the timeout can neither leak +1 nor decrement a gauge
    // that was never incremented.
    let accounting = Arc::new(StuckCallAccounting::new(stuck_gauge));
    let accounting_task = Arc::clone(&accounting);
    let submitted_at = Instant::now();
    let task = spawn_task(move || {
        let started_at = Instant::now();
        // Hold the slot for the TRUE lifetime of the backend call: a
        // blocking task always runs to completion, so the guard drops
        // exactly when the FFI returns (even if the caller timed out or
        // the gRPC future was cancelled long before).
        let _guard = guard;
        let _peer_guard = peer_guard;
        let _context_operation_guard = context_operation_guard;
        // Completion ownership lives INSIDE the blocking closure: the
        // guard drops exactly when the FFI returns — including on panic
        // unwind and after caller cancellation — balancing any timeout
        // publication. Breaker/peer/context guards keep their true
        // lifetimes: caller cancellation releases none of them.
        let _completion =
            StuckCallCompletionGuard { accounting: accounting_task, submitted_at, started_at };
        operation()
    });

    let result = match tokio::time::timeout(timeout, task).await {
        Ok(result) => result,
        Err(_elapsed) => {
            let stuck = accounting.timeout();
            crate::server::resilience::record_backend_timeout();
            tracing::warn!(
                timeout_secs = timeout.as_secs(),
                in_flight = counter.load(Ordering::Relaxed),
                stuck_calls = stuck,
                "Backend call timed out; its breaker slot stays held until the \
                 backend returns. Consider increasing proxy.request_timeout_secs \
                 or investigating HSM responsiveness."
            );
            // A timeout is a transport-level failure of the daemon's own making.
            // Report it to the readiness gauge HERE, then return early, so the
            // ck_rv classifier never sees this proxy-generated FUNCTION_FAILED
            // and can treat a backend-RETURNED DEVICE_ERROR as a per-request
            // response rather than a daemon-health signal (M1). The timeout RV
            // is FUNCTION_FAILED (W1-L3-01): outcome-ambiguous, the backend
            // call may still complete — matching the client-side mapping of a
            // gRPC DeadlineExceeded (ADR-0003 §3).
            report_backend_outcome(false);
            return Ok(Err(CkRv::FUNCTION_FAILED));
        }
    };

    if let Some(healthy) = classify(&result) {
        tracing::debug!(healthy, "backend outcome classified");
        report_backend_outcome(healthy);
    }

    result
}

/// Classify a `spawn_backend` result as healthy (true) or unhealthy
/// (false) from the daemon-level readiness gauge's perspective.
///
/// Transport failures are classified separately from provider responses:
///   * timeouts (reported before returning proxy-generated FUNCTION_FAILED),
///   * `spawn_blocking` panics (`Err(Status)`),
///   * circuit-breaker trips (also `Ok(Err(..))` — `CKR_HOST_MEMORY`,
///     reported separately by `spawn_backend` before this function is
///     called).
///
/// Native DEVICE_REMOVED/HOST_MEMORY also retain their provider-down meaning.
/// Other PKCS#11 application errors (CKR_PIN_INCORRECT, CKR_DATA_INVALID,
/// CKR_MECHANISM_INVALID, …) are normal client-side outcomes; they
/// must NOT trip the readiness gauge, or a noisy authentication user
/// could take the daemon out of the load-balancer rotation.
///
/// Extracted as a pure function so the contract is testable without
/// the global `HEALTH_EVENT_TX` channel state.
fn provider_rv_is_healthy(rv: CkRv) -> bool {
    rv != CkRv::DEVICE_REMOVED && rv != CkRv::HOST_MEMORY
}

fn classify_backend_outcome<T>(result: &Result<CkResult<T>, Status>) -> bool {
    match result {
        Ok(Ok(_)) => true,
        // Genuine backend/HSM-down signals: the device reports that it is gone
        // or out of memory. A single client's request shape cannot induce these,
        // so repeated occurrences remain a daemon-readiness signal.
        Ok(Err(rv)) if !provider_rv_is_healthy(*rv) => {
            tracing::debug!(?rv, "backend outcome: unhealthy");
            false
        }
        // Any OTHER backend-RETURNED CK_RV is a per-request response, NOT daemon
        // health — including the `CKR_DEVICE_ERROR` catch-all (kryoptic & other
        // backends return it for many request-specific conditions) and
        // `CKR_TOKEN_NOT_PRESENT`. Letting these flip readiness would let one
        // noisy client evict the pod for every tenant (M1). The daemon's own
        // transport failures — timeout, circuit-breaker trip, blocking-pool
        // panic — are reported separately and are the only request-path inputs
        // that flip readiness.
        Ok(Err(_)) => true,
        Err(_) => false, // blocking-pool panic / transport break
    }
}

pub(super) fn ck_rv_only(result: CkResult<()>) -> u64 {
    match result {
        Ok(()) => CkRv::OK.0,
        Err(error) => error.0,
    }
}

/// Convert a `CkMechanismParams` returned by the backend into a proto
/// `Mechanism`, deriving the mechanism type from the variant tag.
///
/// Used by all RPCs whose response carries a `mechanism_out` field
/// (Encrypt/Decrypt simple paths + ByteOutputExact + WrapKey). New
/// mechanism variants that surface output parameters must extend the
/// match below; the catch-all is enumerated exhaustively (no bare `_`)
/// so adding a new `CkMechanismParams` variant fails to compile here,
/// forcing the maintainer to triage whether the new variant surfaces
/// `mechanism_out` and add the appropriate arm.
pub(super) fn mechanism_output_to_proto(
    params: CkMechanismParams,
) -> Option<pkcs11_proxy_ng_proto::Mechanism> {
    let mechanism_type = match &params {
        // Variants that surface mechanism output to the caller.
        CkMechanismParams::Gcm(_) => CkMechanismType::AES_GCM,
        CkMechanismParams::Tls12MasterKeyDerive(_) => CkMechanismType::TLS12_MASTER_KEY_DERIVE,
        // Variants that do NOT surface mechanism output (today). The
        // exhaustive enumeration forces a compile error when a new
        // variant is added.
        CkMechanismParams::RsaPkcsPss(_)
        | CkMechanismParams::RsaPkcsOaep(_)
        | CkMechanismParams::Ecdh1Derive(_)
        | CkMechanismParams::Iv(_)
        | CkMechanismParams::Rc5(_)
        | CkMechanismParams::Rc5MacGeneral(_)
        | CkMechanismParams::Rc2MacGeneral(_)
        | CkMechanismParams::Xeddsa(_)
        | CkMechanismParams::TlsMac(_)
        | CkMechanismParams::AesCtr(_)
        | CkMechanismParams::CamelliaCtr(_)
        | CkMechanismParams::Rc2Cbc(_)
        | CkMechanismParams::Rc5Cbc(_)
        | CkMechanismParams::AesCbcEncryptData(_)
        | CkMechanismParams::DesCbcEncryptData(_)
        | CkMechanismParams::AriaCbcEncryptData(_)
        | CkMechanismParams::CamelliaCbcEncryptData(_)
        | CkMechanismParams::SeedCbcEncryptData(_)
        | CkMechanismParams::Ccm(_)
        | CkMechanismParams::ChaCha20(_)
        | CkMechanismParams::Salsa20(_)
        | CkMechanismParams::Salsa20ChaCha20Poly1305(_)
        | CkMechanismParams::GcmWrap(_)
        | CkMechanismParams::CcmWrap(_)
        | CkMechanismParams::Ecdh2Derive(_)
        | CkMechanismParams::EcmqvDerive(_)
        | CkMechanismParams::X942Dh1Derive(_)
        | CkMechanismParams::X942Dh2Derive(_)
        | CkMechanismParams::X942MqvDerive(_)
        | CkMechanismParams::Hkdf(_)
        | CkMechanismParams::Eddsa(_)
        | CkMechanismParams::Gostr3410Derive(_)
        | CkMechanismParams::KeaDerive(_)
        | CkMechanismParams::EcdhAesKeyWrap(_)
        | CkMechanismParams::RsaAesKeyWrap(_)
        | CkMechanismParams::Gostr3410KeyWrap(_)
        | CkMechanismParams::KeyWrapSetOaep(_)
        | CkMechanismParams::Pbe(_)
        | CkMechanismParams::Pkcs5Pbkd2(_)
        | CkMechanismParams::TlsPrf(_)
        | CkMechanismParams::TlsKdf(_)
        | CkMechanismParams::Ssl3MasterKeyDerive(_)
        | CkMechanismParams::Tls12ExtendedMasterKeyDerive(_)
        | CkMechanismParams::Ssl3KeyMat(_)
        | CkMechanismParams::WtlsMasterKeyDerive(_)
        | CkMechanismParams::WtlsPrf(_)
        | CkMechanismParams::WtlsKeyMat(_)
        | CkMechanismParams::IkePrfDerive(_)
        | CkMechanismParams::Ike1PrfDerive(_)
        | CkMechanismParams::Ike1ExtendedDerive(_)
        | CkMechanismParams::Ike2PrfPlusDerive(_)
        | CkMechanismParams::Ike2PrfMultiKeyDerive(_)
        | CkMechanismParams::Ike2PrfResumeDerive(_)
        | CkMechanismParams::DsaParameterGen(_)
        | CkMechanismParams::Sp800108Kdf(_)
        | CkMechanismParams::Sp800108FeedbackKdf(_)
        | CkMechanismParams::X3dhInitiate(_)
        | CkMechanismParams::X3dhRespond(_)
        | CkMechanismParams::X2RatchetInitialize(_)
        | CkMechanismParams::X2RatchetRespond(_)
        | CkMechanismParams::Otp(_)
        | CkMechanismParams::Kip(_)
        | CkMechanismParams::CmsSig(_)
        | CkMechanismParams::SkipjackPrivateWrap(_)
        | CkMechanismParams::SkipjackRelayx(_)
        | CkMechanismParams::MacGeneral(_)
        | CkMechanismParams::ObjectHandle(_)
        | CkMechanismParams::Extract(_)
        | CkMechanismParams::SignAdditionalContext(_)
        | CkMechanismParams::Kmac(_)
        | CkMechanismParams::MuGen(_)
        | CkMechanismParams::KeyDerivationString(_)
        | CkMechanismParams::Raw(_)
        // R9: Flat output effects (S2 §6) — native writes into Flat backing
        // are NOT returned to the caller, so Flat never surfaces
        // `mechanism_out`; Null has no bytes to surface.
        | CkMechanismParams::Flat(_)
        | CkMechanismParams::Null { .. }
        | CkMechanismParams::Ecies(_)
        | CkMechanismParams::AesCmacKeyDerivation(_)
        | CkMechanismParams::Dilithium(_)
        | CkMechanismParams::Kyber(_)
        | CkMechanismParams::HdKeyDerive(_)
        | CkMechanismParams::VendorObjectExtract(_)
        | CkMechanismParams::VendorObjectInsert(_) => return None,
    };
    // Only Gcm and Tls12MasterKeyDerive reach this conversion, and
    // neither shape carries templates or nested mechanisms, so the
    // fallible conversion cannot fail here (the nested-template
    // refusal, W1-C8-01, is its only Err source). `.ok()` preserves
    // the existing "variant does not surface output" contract; a
    // future surfaced variant carrying templates must propagate the
    // error loudly at its call sites instead.
    pkcs11_proxy_ng_proto::Mechanism::try_from(&CkMechanism {
        mechanism_type,
        params: Some(params),
    })
    .ok()
}

pub(super) async fn context_exists(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
) -> bool {
    ctx_mgr.get_context(ctx_id, |_| ()).await.is_some()
}

pub(super) async fn resolve_slot(
    ctx_mgr: &Arc<ContextManager>,
    slot_id: u64,
) -> Result<BackendSlotId, CkRv> {
    ctx_mgr.resolve_slot(VirtualSlotId(slot_id)).await.ok_or(CkRv::SLOT_ID_INVALID)
}

pub(super) fn parse_mechanism(
    mechanism: Option<pkcs11_proxy_ng_proto::Mechanism>,
) -> Result<CkMechanism, CkRv> {
    let proto_mechanism = mechanism.ok_or(CkRv::ARGUMENTS_BAD)?;
    CkMechanism::try_from(&proto_mechanism)
}

pub(super) async fn resolve_session(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    session_handle: u64,
) -> Result<CkSessionHandle, CkRv> {
    let Some((session, suspended)) = ctx_mgr
        .get_context(ctx_id, |ctx| {
            let virt = VirtualHandle(session_handle);
            (ctx.session_handles.resolve(virt), ctx.session_handles.suspended_backend(virt))
        })
        .await
    else {
        return Err(CkRv::CRYPTOKI_NOT_INITIALIZED);
    };

    match (session, suspended) {
        (Some(backend_session), _) => Ok(CkSessionHandle(backend_session.0 as u64)),
        // F2: suspended by an in-flight close — the handle's fate is
        // owned elsewhere. Answer outcome-ambiguous FUNCTION_FAILED
        // (W1-L3-01, the same verdict as a skipped-suspended batch
        // member or a timed-out close) instead of
        // SESSION_HANDLE_INVALID, so the shim's lazy suspect
        // reconciliation stays suspect instead of evicting a member the
        // owner may reactivate. Proven-gone (neither map names it)
        // keeps SESSION_HANDLE_INVALID.
        (None, Some(_)) => Err(CkRv::FUNCTION_FAILED),
        (None, None) => Err(CkRv::SESSION_HANDLE_INVALID),
    }
}

/// Resolve a virtual session to its backend session, owning slot, and current
/// login state in a single context-locked read (shared by login/logout — M7).
/// Returns the CK_RV the caller should surface when the context is gone
/// (`CRYPTOKI_NOT_INITIALIZED`) or the session handle is unknown
/// (`SESSION_HANDLE_INVALID`).
///
/// W1-L11-16: the shared home for this triple read (moved out of auth.rs so
/// auth routes through the service_utils resolve_* helpers); the
/// single-locked-read semantics are unchanged.
pub(super) async fn resolve_session_slot_login(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    session_handle: u64,
) -> Result<(CkSessionHandle, BackendSlotId, Option<LoginState>), CkRv> {
    let resolved = ctx_mgr
        .get_context(ctx_id, |ctx| {
            let virtual_session = VirtualHandle(session_handle);
            let backend_session = ctx.session_handles.resolve(virtual_session);
            let slot = ctx.session_slots.get(&virtual_session).copied();
            let current_login_state = slot.and_then(|slot| ctx.login_state.get(&slot).copied());
            (backend_session, slot, current_login_state)
        })
        .await;

    match resolved {
        None => Err(CkRv::CRYPTOKI_NOT_INITIALIZED),
        Some((Some(backend_session), Some(slot), current_login_state)) => {
            Ok((CkSessionHandle(backend_session.0 as u64), slot, current_login_state))
        }
        Some(_) => Err(CkRv::SESSION_HANDLE_INVALID),
    }
}

/// Resolve the caller's identity and the token `(label, serial)` for the
/// session that owns `virtual_session`.
///
/// This is the shared identity + slot-info prologue for the per-object
/// authorization gate (`gate_object_handle`, USE-time) and the
/// `find_objects` enumeration filter (G3-PR2). Extracting it here keeps
/// the two call sites DRY — neither duplicates the identity lookup, slot
/// lookup, or token-info cache logic.
///
/// Returns `None` (fail-closed) when:
/// - the context is gone,
/// - the session is not registered in `session_slots`,
/// - the slot's token info is unavailable (`TOKEN_NOT_PRESENT`, backend
///   error, or transport failure).
pub(super) async fn resolve_object_authz_context(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: u64,
) -> Option<(AuthenticatedIdentity, String, String)> {
    // Step 1: Resolve the caller's identity from the context.
    let identity =
        super::authorization::context_identity(&ctx.context_manager, ctx_id).await.ok()?;

    // Step 2: Resolve the slot that owns this session → (label, serial).
    let backend_slot =
        ctx.context_manager.slot_for_session(ctx_id, VirtualHandle(virtual_session)).await?;

    let (label, serial) = match ctx.context_manager.cached_token_info(backend_slot) {
        Some(cached) => cached,
        None => {
            // Generation-guarded publication (T09): a fetch started before
            // a reinit must not reinsert stale label/serial after its
            // invalidation.
            let generation = ctx.context_manager.authz_generation();
            let backend_ref = ctx.backend.clone();
            match spawn_backend(move || backend_ref.get_token_info(backend_slot.0)).await {
                Ok(Ok(info)) => {
                    ctx.context_manager.cache_token_info_if_generation(
                        backend_slot,
                        info.label.clone(),
                        info.serial_number.clone(),
                        generation,
                    );
                    (info.label, info.serial_number)
                }
                // TOKEN_NOT_PRESENT, backend CkRv error, or transport failure.
                _ => return None, // fail-closed
            }
        }
    };

    Some((identity, label, serial))
}

/// Per-object authorization gate (G3-PR1, ADR-0012).
///
/// Called when `ctx.token_policy.per_object_active()` is `true` AND
/// the object resolved to a real backend handle (non-zero).  Returns the
/// original `backend_object` when the identity is allowed to use it;
/// returns `CkObjectHandle(0)` (the NOT-FOUND sentinel) otherwise.
///
/// **Invisible-denial contract (ADR-0012 §G3):** a denied object must
/// appear byte-for-byte identical to a non-existent one on the **RV**,
/// **audit**, and **metric** axes.  The caller substitutes the denied handle
/// with 0, exactly as the not-found path does.  No early return with a
/// different RV; no distinct audit record; no metric.  The backend returns
/// the operation's own handle-invalid code (`CKR_OBJECT_HANDLE_INVALID` for
/// object ops, `CKR_KEY_HANDLE_INVALID` for key ops); since both paths use
/// handle 0, the deny and not-found codes converge automatically.
///
/// **Timing note (I1):** the denial is NOT constant-latency.  A not-found
/// virtual handle (never registered) skips the backend entirely; a denied
/// handle (registered but policy-blocked) incurs a `C_GetAttributeValue`
/// (`CKA_UNIQUE_ID`) round-trip.  This timing side-channel is accepted; a
/// constant-latency denial
/// path (padding the not-found path with phantom backend calls) is tracked
/// as a future refinement.
///
/// **Fail-closed semantics:**
/// - Identity unavailable → deny (handle 0).
/// - Session's slot unknown → deny.
/// - Token info fetch fails → deny.
/// - `CKA_UNIQUE_ID` absent or empty and the identity has an `objects` grant → deny.
/// - `CKA_CLASS` absent and the identity has a `classes` grant → deny.
/// - `object_permitted` returns false → deny.
///
/// NOTE: enumeration-time filtering of `find_objects` results is implemented
/// by G3-PR2 (`find_objects` in `object/search.rs`).  This gate covers
/// USE-time only; session objects that pass the enumeration filter have their
/// `CKA_UNIQUE_ID` pre-cached so this gate avoids a re-fetch.
pub(super) async fn gate_object_handle(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: u64,
    virtual_object: u64,
    backend_session: BackendHandle,
    backend_object: CkObjectHandle,
) -> CkObjectHandle {
    let backend_session = CkSessionHandle(backend_session.0 as u64);

    // --- 1. Resolve identity and (label, serial) via shared helper ---
    let Some(principal) = resolve_object_authz_context(ctx, ctx_id, virtual_session).await else {
        return CkObjectHandle(0); // fail-closed
    };
    let (identity, label, serial) = &principal;

    // --- 2. Nothing to check ---
    let policy = &ctx.token_policy;
    if policy.allows_every_object(identity, label, serial) {
        return backend_object;
    }

    // --- 3. Resolve ObjectMetadata from cache or backend ---
    // Only session objects are cached, for the lifetime of the virtual handle.
    // Another program can replace a token object at any time, and the new one may
    // get the same number, so the provider is asked every time.
    let meta = match ctx.context_manager.object_metadata(ctx_id, virtual_object).await {
        Some(cached) => cached,
        None => {
            let read = Moment::now();
            let Some(fetched) =
                super::authorization::fetch_object_metadata(ctx, backend_session, backend_object)
                    .await
            else {
                return CkObjectHandle(0); // fail-closed
            };
            ctx.context_manager
                .cache_object_metadata(ctx_id, virtual_object, fetched.clone(), read)
                .await;
            fetched
        }
    };

    // --- 4. Policy check ---
    // A client can use an object that it created, although an `objects` grant
    // cannot list its provider-assigned CKA_UNIQUE_ID in advance (I3). That holds
    // for this client only, until its login ends (see `login_ended`), and only
    // while the number still names the object that it created.
    let created = ctx
        .context_manager
        .created_object(ctx_id, virtual_object)
        .await
        .is_some_and(|created| created == CreatedObject::Identified(meta.unique_id.clone()));
    // Constant-work deny: substitute the NOT-FOUND sentinel. The handler
    // forwards handle 0 to the backend which returns CKR_OBJECT_HANDLE_INVALID,
    // IDENTICAL to a genuinely-nonexistent object. No log, no audit, no metric.
    if super::authorization::object_permitted(policy, &principal, &meta, created) {
        backend_object
    } else {
        CkObjectHandle(0)
    }
}

/// [`resolve_session_and_object`] for a key handle.
pub(super) async fn resolve_session_and_key(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    session_handle: u64,
    key_handle: u64,
) -> Result<(CkSessionHandle, CkObjectHandle), CkRv> {
    resolve_session_and_object(ctx, ctx_id, session_handle, key_handle).await
}

pub(super) async fn resolve_session_and_object(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    session_handle: u64,
    object_handle: u64,
) -> Result<(CkSessionHandle, CkObjectHandle), CkRv> {
    let Some((session, suspended, key)) = ctx
        .context_manager
        .get_context(ctx_id, |c| {
            let virt = VirtualHandle(session_handle);
            (
                c.session_handles.resolve(virt),
                c.session_handles.suspended_backend(virt),
                c.object_in_session(virt, VirtualHandle(object_handle)),
            )
        })
        .await
    else {
        return Err(CkRv::CRYPTOKI_NOT_INITIALIZED);
    };

    // F2: suspended reads ambiguous (same verdict as `resolve_session` —
    // the suspend may have landed between the caller's first session read
    // and this second read).
    let backend_session = match (session, suspended) {
        (Some(backend), _) => backend,
        (None, Some(_)) => return Err(CkRv::FUNCTION_FAILED),
        (None, None) => return Err(CkRv::SESSION_HANDLE_INVALID),
    };
    // A handle the proxy does not know, or whose object was destroyed, goes to the
    // provider as CK_INVALID_HANDLE (0), so that the provider decides the error
    // and its priority. Providers disagree on the code (CKR_KEY_HANDLE_INVALID,
    // CKR_OBJECT_HANDLE_INVALID, or one for the role of a key), but give the same
    // one for 0 as for a destroyed object.
    let backend_key = key.map_or(CkObjectHandle(0), |h| CkObjectHandle(h.0 as u64));
    // D6(1): a logically-logged-out caller must not USE a private object even
    // when the shared backend token is logged in by other tenants. Unknown
    // handles (0) skip the check — the backend decides their error. Authn
    // runs before the authz gate below.
    if backend_key.0 != 0 {
        ensure_private_use_allowed(
            ctx,
            ctx_id,
            session_handle,
            object_handle,
            CkSessionHandle(backend_session.0),
            backend_key,
        )
        .await?;
    }
    // Per-object / per-class gate: enter when any object or class grant is
    // active AND the key resolved to a real handle. When both flags are false
    // (no policy configured) this is a zero-overhead transparent pass-through.
    let backend_key = if (ctx.token_policy.per_object_active()
        || ctx.token_policy.per_class_active())
        && backend_key.0 != 0
    {
        gate_object_handle(ctx, ctx_id, session_handle, object_handle, backend_session, backend_key)
            .await
    } else {
        backend_key
    };
    Ok((CkSessionHandle(backend_session.0 as u64), backend_key))
}

pub(super) async fn resolve_session_and_two_objects(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    session_handle: u64,
    first_object_handle: u64,
    second_object_handle: u64,
) -> Result<(CkSessionHandle, CkObjectHandle, CkObjectHandle), CkRv> {
    let Some((session, suspended, first_object, second_object)) = ctx
        .context_manager
        .get_context(ctx_id, |c| {
            let virt = VirtualHandle(session_handle);
            (
                c.session_handles.resolve(virt),
                c.session_handles.suspended_backend(virt),
                c.object_in_session(virt, VirtualHandle(first_object_handle)),
                c.object_in_session(virt, VirtualHandle(second_object_handle)),
            )
        })
        .await
    else {
        return Err(CkRv::CRYPTOKI_NOT_INITIALIZED);
    };

    // F2: suspended reads ambiguous (same verdict as `resolve_session`).
    let backend_session = match (session, suspended) {
        (Some(backend), _) => backend,
        (None, Some(_)) => return Err(CkRv::FUNCTION_FAILED),
        (None, None) => return Err(CkRv::SESSION_HANDLE_INVALID),
    };
    // Forward CK_INVALID_HANDLE to backend when either key is unknown or
    // destroyed; see resolve_session_and_object for rationale. Local context/session validation
    // remains explicit; backend-visible object handle priority stays backend-owned.
    let first_backend_object =
        first_object.map_or(CkObjectHandle(0), |h| CkObjectHandle(h.0 as u64));
    let second_backend_object =
        second_object.map_or(CkObjectHandle(0), |h| CkObjectHandle(h.0 as u64));
    // D6(1): refuse private-object USE while logically logged out (each
    // handle independently; unknown handles skip — the backend decides).
    for (virtual_object, backend_object) in
        [(first_object_handle, first_backend_object), (second_object_handle, second_backend_object)]
    {
        if backend_object.0 != 0 {
            ensure_private_use_allowed(
                ctx,
                ctx_id,
                session_handle,
                virtual_object,
                CkSessionHandle(backend_session.0),
                backend_object,
            )
            .await?;
        }
    }
    // Per-object / per-class gate: gate each object independently (the two-object
    // operations are wrapping/unwrapping where BOTH handles must be authorized).
    // Zero-overhead when both per_object_active() and per_class_active() are false.
    let (first_backend_object, second_backend_object) =
        if ctx.token_policy.per_object_active() || ctx.token_policy.per_class_active() {
            let first = if first_backend_object.0 != 0 {
                gate_object_handle(
                    ctx,
                    ctx_id,
                    session_handle,
                    first_object_handle,
                    backend_session,
                    first_backend_object,
                )
                .await
            } else {
                first_backend_object
            };
            let second = if second_backend_object.0 != 0 {
                gate_object_handle(
                    ctx,
                    ctx_id,
                    session_handle,
                    second_object_handle,
                    backend_session,
                    second_backend_object,
                )
                .await
            } else {
                second_backend_object
            };
            (first, second)
        } else {
            (first_backend_object, second_backend_object)
        };

    Ok((CkSessionHandle(backend_session.0 as u64), first_backend_object, second_backend_object))
}

/// True when `template` declares `CKA_TOKEN` as a true value — i.e. a token
/// object, whose handle persists across the application's sessions and must NOT
/// be evicted on session close. The bool may arrive as a typed `Bool`, a raw
/// `CK_BBOOL` byte, or a ulong, so all encodings are accepted (B2).
///
/// If the template is not clear, the provider may make a session object. Then this
/// is `false`: a handle that outlives its object could name another one.
pub(super) fn template_declares_token_object(template: &[CkAttribute]) -> bool {
    let is_true = |attr: &CkAttribute| match &attr.value {
        Some(CkAttributeValue::Bool(b)) => *b,
        Some(CkAttributeValue::Ulong(u)) => {
            (*u as std::ffi::c_ulong).to_ne_bytes().first().is_some_and(|&b| b != 0)
        }
        Some(CkAttributeValue::Bytes(raw) | CkAttributeValue::String(raw)) => {
            raw.expose(|raw| raw.first().is_some_and(|&b| b != 0))
        }
        Some(CkAttributeValue::NestedTemplate(_)) | None => false,
    };
    let mut values =
        template.iter().filter(|attr| attr.attr_type == CkAttributeType::TOKEN).peekable();
    values.peek().is_some() && values.all(is_true)
}

/// True when `template` declares `CKA_PRIVATE` as a true value — i.e. a private
/// object, which natively requires the calling application to be logged in.
/// Accepts every bool encoding (`Bool`, raw `CK_BBOOL` byte, ulong), because the
/// provider gets the same bytes from each. If the template is not clear, this is
/// `true`, the stricter case (D6(1)).
pub(super) fn template_declares_private_object(template: &[CkAttribute]) -> bool {
    let is_private = |attr: &&CkAttribute| attr.attr_type == CkAttributeType::PRIVATE;
    template.iter().filter(is_private).any(|attr| match &attr.value {
        Some(CkAttributeValue::Bool(b)) => *b,
        Some(CkAttributeValue::Ulong(u)) => *u != 0,
        Some(CkAttributeValue::Bytes(raw) | CkAttributeValue::String(raw)) => {
            raw.expose(|raw| raw.first().is_some_and(|&b| b != 0))
        }
        // Only a modified client sends a template here, and what a provider reads
        // from one is unknown.
        Some(CkAttributeValue::NestedTemplate(_)) => true,
        None => false,
    })
}

/// True when `template` carries any `CKA_PRIVATE` attribute, whatever its value
/// (presence check for copy-inheritance: an explicit `False` makes a public
/// copy even of a private source).
pub(super) fn template_has_private_attr(template: &[CkAttribute]) -> bool {
    template.iter().any(|attr| attr.attr_type == CkAttributeType::PRIVATE)
}

/// Logical login state of `ctx_id` for the slot owning `virtual_session`
/// (`None` = logically logged out, or the session is unknown to the context).
pub(super) async fn session_slot_login_state(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    virtual_session: u64,
) -> Option<LoginState> {
    ctx_mgr
        .get_context(ctx_id, |ctx| {
            ctx.session_slots
                .get(&VirtualHandle(virtual_session))
                .copied()
                .and_then(|slot| ctx.login_state.get(&slot).copied())
        })
        .await
        .flatten()
}

/// D6(1) contended-login marker read: true when this context presented a
/// PIN for `slot` and the backend answered ALREADY — the slot is
/// physically logged in but the PIN is unverified, so no `LoginState`
/// was minted (D6(3)) and the holder index is untouched. The gates
/// forward (backend verdict authoritative) instead of refusing 257.
pub(super) async fn session_slot_contended_login(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    slot: BackendSlotId,
) -> bool {
    ctx_mgr
        .get_context(ctx_id, |ctx| ctx.contended_slot_login.contains(&slot))
        .await
        .unwrap_or(false)
}

/// D6(1) enforcement for object-MINTING operations (create/copy/generate/
/// derive/unwrap), as refined in T20: when the calling context is logically
/// logged out on the session's slot and `template` declares the new object
/// private, refuse with `CKR_USER_NOT_LOGGED_IN` — but ONLY while another
/// live tenant holds the slot login (forwarding would ride their backend
/// login). With no other holder the backend is truly logged out, so its
/// verdict is unpolluted and authoritative: forward and return whatever it
/// says (lenient backends such as NSS allow logged-out private session
/// mints; strict backends refuse — both match direct exactly). The old
/// unconditional refusal diverged from every lenient backend (21 lanes).
///
/// Refuse a template-declared private mint when this context is logged out
/// and another logical context holds the slot login — unless this context
/// presented a PIN and the backend answered ALREADY (contended-login
/// marker: the slot is physically logged in, so forward and let the
/// backend's verdict decide). Otherwise leave the
/// provider's verdict unchanged. The holder snapshot does not prove physical
/// logout: native calls can outlive their waits, and cleanup can fail.
/// Missing privacy attributes also need provider-default interpretation.
/// These are deferred isolation limits; v0.2 supports one trusted logical
/// client per daemon/provider instance (doc/release/v0.3.0-scope.md).
/// Unknown sessions fail closed (refuse), preserving error precedence for
/// the downstream handle resolve.
pub(super) async fn ensure_private_mint_allowed(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    virtual_session: u64,
    template: &[CkAttribute],
) -> Result<(), CkRv> {
    if !template_declares_private_object(template) {
        return Ok(());
    }
    let (_, slot, login_state) =
        match resolve_session_slot_login(ctx_mgr, ctx_id, virtual_session).await {
            Ok(triple) => triple,
            Err(_) => return Err(CkRv::USER_NOT_LOGGED_IN),
        };
    // Contended-login refinement: a context that presented a PIN and got
    // backend ALREADY forwards — the backend is physically logged in and
    // its verdict is authoritative. Only contexts that never presented
    // credentials are refused (anti-riding).
    if login_state.is_none()
        && !session_slot_contended_login(ctx_mgr, ctx_id, slot).await
        && ctx_mgr.other_login_state_for_slot(slot, ctx_id)
    {
        return Err(CkRv::USER_NOT_LOGGED_IN);
    }
    Ok(())
}

/// Outcome of a single boolean-attribute probe (T20 visibility refinement).
/// `Present(b)` is a decoded value; `AttrAbsent` is attribute-absence — the
/// call failed with `ATTRIBUTE_TYPE_INVALID`, or succeeded with a
/// per-attribute `CK_UNAVAILABLE_INFORMATION` marker (value `None`);
/// `Failed` is any other backend/transport error or an undecodable value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoolAttrProbe {
    Present(bool),
    AttrAbsent,
    Failed,
}

/// Shared single-attribute boolean probe behind the read-only find filters
/// (`CKA_PRIVATE` / `CKA_TOKEN`). Read-only; never disturbs other tenants.
async fn probe_bool_attr(
    ctx: &HandlerContext,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
    attr_type: CkAttributeType,
) -> BoolAttrProbe {
    let backend = ctx.backend.clone();
    let fetched = spawn_backend(move || {
        let mut template = [CkAttribute { attr_type, value: Some(CkAttributeValue::Bool(false)) }];
        let outcome =
            match backend.get_attribute_value(backend_session, backend_object, &mut template) {
                Ok(()) => match template.first().and_then(|attr| attr.value.as_ref()) {
                    None => BoolAttrProbe::AttrAbsent,
                    Some(CkAttributeValue::Bool(b)) => BoolAttrProbe::Present(*b),
                    Some(CkAttributeValue::Bytes(bytes)) => BoolAttrProbe::Present(
                        bytes.expose(|raw| raw.first().is_some_and(|&b| b != 0)),
                    ),
                    Some(CkAttributeValue::Ulong(u)) => BoolAttrProbe::Present(*u != 0),
                    Some(_) => BoolAttrProbe::Failed,
                },
                Err(e) if e == CkRv::ATTRIBUTE_TYPE_INVALID => BoolAttrProbe::AttrAbsent,
                Err(_) => BoolAttrProbe::Failed,
            };
        Ok(outcome)
    })
    .await;
    match fetched {
        Ok(Ok(outcome)) => outcome,
        _ => BoolAttrProbe::Failed,
    }
}

/// Read `CKA_PRIVATE` for one backend object. Returns `true` only on a
/// positive True; any backend error, transport failure, or absent/unparseable
/// value returns `false` so the caller falls through to the real operation
/// and the backend's own faithful verdict (fail-open to the backend — the
/// D6(1) refusal only fires for known-private objects).
async fn backend_object_is_private(
    ctx: &HandlerContext,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> bool {
    matches!(
        probe_bool_attr(ctx, backend_session, backend_object, CkAttributeType::PRIVATE).await,
        BoolAttrProbe::Present(true)
    )
}

/// F-04: known-public probe for find-enumeration filtering. Returns `true`
/// when the probe positively reports public, or when the attribute is absent
/// on a spec "other"-class object (see [`is_other_object_class`]); unknown
/// privacy otherwise hides the object (fail-closed — unlike USE there is no
/// backend verdict to fall back to, and a logged-out context must not
/// observe private objects).
pub(super) async fn backend_object_known_public(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    session: VirtualHandle,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> bool {
    match probe_bool_attr(ctx, backend_session, backend_object, CkAttributeType::PRIVATE).await {
        BoolAttrProbe::Present(public) => !public,
        // Absent PRIVATE on an "other"-class object is spec-compliant (no
        // storage attributes); such objects are token-global metadata —
        // fail open. Anything else stays fail-closed.
        BoolAttrProbe::AttrAbsent => {
            // Issue #36: backends that omit CKA_PRIVATE for objects
            // minted without the flag (Haskoki stores only explicit
            // attributes and treats absent as public — direct finds
            // such objects while logged out) need the mint-recorded
            // bit, or every flag-less object hides fail-closed. Honor
            // it only when this context minted the object as public;
            // recorded-private, unrecorded, and foreign objects keep
            // the fail-closed carve-out below.
            if ctx.context_manager.mint_recorded_private(ctx_id, session, backend_object).await
                == Some(false)
            {
                return true;
            }
            backend_object_has_other_class(ctx, backend_session, backend_object).await
        }
        BoolAttrProbe::Failed => false,
    }
}

/// CROSS-PROC-001: known-token probe for find-enumeration filtering.
/// Returns `true` when the probe positively reports a token object, or when
/// the attribute is absent on a spec "other"-class object (see
/// [`is_other_object_class`]); session-scoped or otherwise-unknown objects
/// return `false` (fail-closed — an unknown session object belongs to
/// another context and must hide).
pub(super) async fn backend_object_known_token(
    ctx: &HandlerContext,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> bool {
    backend_object_token_state(ctx, backend_session, backend_object).await.unwrap_or(false)
}

/// Actual token lifetime when known. Preserve unknown metadata separately
/// from a positively observed session object so copy registration can fall
/// back to an unambiguous explicit TOKEN override without overriding false.
pub(super) async fn backend_object_token_state(
    ctx: &HandlerContext,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> Option<bool> {
    match probe_bool_attr(ctx, backend_session, backend_object, CkAttributeType::TOKEN).await {
        BoolAttrProbe::Present(token) => Some(token),
        // Spec other-class objects lack TOKEN and are token-global metadata.
        BoolAttrProbe::AttrAbsent => {
            backend_object_has_other_class(ctx, backend_session, backend_object)
                .await
                .then_some(true)
        }
        BoolAttrProbe::Failed => None,
    }
}

/// T20 visibility: PKCS#11 "other" object classes (OASIS
/// `object_classification`: HW_FEATURE, MECHANISM, PROFILE, VALIDATION)
/// possess no storage attributes, so spec-compliant backends answer
/// `CKA_TOKEN` / `CKA_PRIVATE` with `ATTRIBUTE_TYPE_INVALID` (observed
/// natively on kryoptic mechanism objects). They are token-global
/// metadata by design — never secrets — so attribute-absence fails open
/// for them, matching direct (where no proxy filter hides them).
/// Storage classes and unknown/vendor classes stay fail-closed.
fn is_other_object_class(class: CkObjectClass) -> bool {
    matches!(
        class,
        CkObjectClass::HW_FEATURE
            | CkObjectClass::MECHANISM
            | CkObjectClass::PROFILE
            | CkObjectClass::VALIDATION
    )
}

/// `CKA_CLASS` probe for one backend object: the class value, or `None` on
/// any failure or undecodable value (fail-closed — callers treat unknown
/// class as storage).
async fn probe_object_class(
    ctx: &HandlerContext,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> Option<CkObjectClass> {
    let backend = ctx.backend.clone();
    let fetched = spawn_backend(move || {
        let mut template = [CkAttribute {
            attr_type: CkAttributeType::CLASS,
            value: Some(CkAttributeValue::Ulong(0)),
        }];
        let class =
            match backend.get_attribute_value(backend_session, backend_object, &mut template) {
                Ok(()) => match template.first().and_then(|attr| attr.value.as_ref()) {
                    Some(CkAttributeValue::Ulong(u)) => Some(CkObjectClass(*u)),
                    Some(CkAttributeValue::Bytes(bytes)) => bytes.expose(|raw| {
                        if raw.len() == size_of::<u64>() {
                            let mut buf = [0u8; 8];
                            buf.copy_from_slice(raw);
                            Some(CkObjectClass(u64::from_ne_bytes(buf)))
                        } else if raw.len() == size_of::<u32>() {
                            let mut buf = [0u8; 4];
                            buf.copy_from_slice(raw);
                            Some(CkObjectClass(u64::from(u32::from_ne_bytes(buf))))
                        } else {
                            None
                        }
                    }),
                    _ => None,
                },
                Err(_) => None,
            };
        Ok(class)
    })
    .await;
    match fetched {
        Ok(Ok(class)) => class,
        _ => None,
    }
}

/// True when the object's probed class is a spec "other" class (see
/// [`is_other_object_class`]); any probe failure reads as storage
/// (fail-closed).
async fn backend_object_has_other_class(
    ctx: &HandlerContext,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> bool {
    probe_object_class(ctx, backend_session, backend_object)
        .await
        .is_some_and(is_other_object_class)
}

/// CROSS-PROC-001: true when `backend_object` already maps in the calling
/// context — minted here, or admitted by an earlier vetted find. Such
/// handles skip the token probe (their visibility was already decided).
///
/// Residual: handle-recycling ABA. `C_DestroyObject` evicts the object's
/// mappings in every context (`destroy_object_evicts_mapping_in_other_contexts`),
/// so a mapping can go stale when the provider deletes an object out-of-band
/// (another application sharing the token) and recycles its handle number, or
/// when a create or find result is registered after a destroy that another
/// client completed meanwhile. The mint-recorded privacy bit cannot outlive its
/// mapping (`mint_recorded_private` resolves through the live map; unmapped
/// reads fail closed to `None`).
///
/// Two related legs stay open for the later multi-client version (v0.4
/// scope): session close and logout evict
/// only the acting context's session mappings, and there is no global
/// object→backend-session link to broadcast with (mappings record the
/// virtual session, which is per-context). The intended design is lazy
/// per-backend-session epochs: record the epoch at map time, bump it on
/// close/logout, and treat older-epoch mappings as invalid at resolve
/// time. A per-slot epoch is NOT acceptable (an unrelated close would
/// kill legitimate public session handles — spec violation). Fail-closed
/// everywhere else — accepted.
pub(super) async fn context_maps_backend_object(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    session: VirtualHandle,
    backend_object: CkObjectHandle,
) -> bool {
    ctx_mgr
        .get_context(ctx_id, |c| c.known_object(session, BackendHandle(backend_object.0)).is_some())
        .await
        .unwrap_or(false)
}

/// CROSS-PROC-001: cross-context session-object isolation for find.
/// Session objects are visible to every backend session of the daemon's
/// single backend application — including other tenants' contexts — so a
/// find result is shown only when this context already maps it (minted
/// here or vetted by an earlier find) or it probes as a token object
/// (app-global by design). Fail-closed throughout: probe failure hides.
pub(super) async fn find_result_visible_to_context(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    session: VirtualHandle,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> bool {
    if context_maps_backend_object(&ctx.context_manager, ctx_id, session, backend_object).await {
        return true;
    }
    backend_object_known_token(ctx, backend_session, backend_object).await
}

/// D6(1) enforcement for object/key USE (sign/verify/encrypt/decrypt/digest
/// init, get/set attributes, wrap/unwrap/derive keys, ...), as refined in
/// T20: when the calling context is logically logged out on the session's
/// slot and the object is private, refuse with `CKR_USER_NOT_LOGGED_IN` —
/// but ONLY while another live tenant holds the slot login (forwarding
/// would ride their backend login). With no other holder the backend is
/// truly logged out, so its verdict is unpolluted and authoritative:
/// forward and return whatever it says (lenient backends such as NSS
/// allow logged-out use of own private session objects; strict backends
/// refuse — both match direct exactly). The old unconditional refusal
/// diverged from every lenient backend (21 lanes).
///
/// Cost: the logged-in path costs one in-memory map read. The logged-out path
/// decides from the mint-recorded privacy bit when known (still no backend
/// call, so cache-hit and coalescer semantics are unchanged) and probes
/// `CKA_PRIVATE` from the backend — a read-only probe that never disturbs
/// other tenants — only for unknown (find-registered / backend-minted)
/// objects.
/// Privacy bit for one object: the mint-recorded bit when known, else a
/// single backend `CKA_PRIVATE` probe (fail-open `false` — the caller falls
/// through to the backend's own faithful verdict).
///
/// Read the cached privacy bit, or probe CKA_PRIVATE when it is uncached.
/// The current boolean representation can conflate unknown metadata with
/// false and can retain stale defaults. It is not authoritative evidence
/// for multi-client isolation; see the deferred later-version (v0.4 scope)
/// privacy contract.
pub(super) async fn object_is_private(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_object: u64,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> bool {
    let known = ctx
        .context_manager
        .get_context(ctx_id, |c| c.object_private.get(&VirtualHandle(virtual_object)).copied())
        .await
        .flatten();
    match known {
        Some(private) => private,
        None => backend_object_is_private(ctx, backend_session, backend_object).await,
    }
}

/// Refuse a private-object use by a logged-out context while another logical
/// holder is recorded — unless this context presented a PIN and the backend
/// answered ALREADY (contended-login marker: forward, backend decides).
/// An empty holder map does not prove native logout;
/// v0.2's supported deployment has one trusted logical client per instance.
pub(super) async fn ensure_private_use_allowed(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: u64,
    virtual_object: u64,
    backend_session: CkSessionHandle,
    backend_object: CkObjectHandle,
) -> Result<(), CkRv> {
    let (_, slot, login_state) =
        match resolve_session_slot_login(&ctx.context_manager, ctx_id, virtual_session).await {
            Ok(triple) => triple,
            Err(_) => {
                // Unknown session: fail closed exactly like the old gate
                // (refuse when private), preserving error precedence for
                // the downstream handle resolve.
                if object_is_private(ctx, ctx_id, virtual_object, backend_session, backend_object)
                    .await
                {
                    return Err(CkRv::USER_NOT_LOGGED_IN);
                }
                return Ok(());
            }
        };
    if login_state.is_some() {
        return Ok(());
    }
    // Contended-login refinement (same rule as the mint gate): a context
    // that presented a PIN and got backend ALREADY forwards.
    if object_is_private(ctx, ctx_id, virtual_object, backend_session, backend_object).await
        && !session_slot_contended_login(&ctx.context_manager, ctx_id, slot).await
        && ctx.context_manager.other_login_state_for_slot(slot, ctx_id)
    {
        return Err(CkRv::USER_NOT_LOGGED_IN);
    }
    Ok(())
}

/// Register a backend object handle and, when it is a session object, record it
/// under `session` so it is evicted when that session closes (B2). Returns the
/// virtual object handle (0 if the context is gone).
///
/// This is a MINTING registration (generate/create/unwrap/derive path,
/// including SP800-108 additional derived keys and SSL3/TLS/WTLS key-mat
/// OUT handles virtualized out of a successful derive's `mechanism_out`).
/// The new object is identified and inserted into `created_objects`, so the
/// per-object gate (`gate_object_handle`) allows the creating context to use it
/// even when its backend-assigned `CKA_UNIQUE_ID` is not in the pre-configured
/// `objects` grant (G3-PR3 Task 2).
///
/// `is_private` records the template-declared `CKA_PRIVATE` bit for the D6(1)
/// logical-login enforcement.
///
/// `started` is a moment before the provider call that created the object (see
/// [`ContextManager::note_object_minted`]).
pub(super) async fn register_created_object(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: VirtualHandle,
    session: CkSessionHandle,
    object: CkObjectHandle,
    is_token_object: bool,
    is_private: bool,
    started: Moment,
) -> u64 {
    let handle = map_created_object(
        &ctx.context_manager,
        ctx_id,
        virtual_session,
        object,
        is_token_object,
        Some(is_private),
        started,
    )
    .await;
    identify_created(ctx, ctx_id, virtual_session, session, &[handle]).await;
    handle
}

/// [`register_created_object`] for fixtures, which bypass real minting: without
/// identifying the object. If `is_private` is `None`, the privacy bit stays
/// unknown, so logged-out USE probes the backend once per operation.
#[cfg(test)]
pub(super) use map_created_object as register_session_object_handle;

pub(super) async fn map_created_object(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    session: VirtualHandle,
    backend_handle: CkObjectHandle,
    is_token_object: bool,
    is_private: Option<bool>,
    started: Moment,
) -> u64 {
    ctx_mgr.note_object_minted(ctx_id, session, BackendHandle(backend_handle.0), started);
    ctx_mgr
        .get_context(ctx_id, |ctx| {
            let virtual_object = ctx.register_object(session, BackendHandle(backend_handle.0));
            if !is_token_object {
                ctx.record_session_object(session, virtual_object);
            }
            // Minting: the creating context can always use what it generated.
            ctx.record_created(virtual_object, started);
            if let Some(private) = is_private {
                ctx.object_private.insert(virtual_object, private);
            }
            virtual_object.0
        })
        .await
        .unwrap_or(0)
}

/// A key of a new pair, with what its template says about it.
pub(super) struct NewKey {
    pub(super) object: CkObjectHandle,
    pub(super) is_token: bool,
    pub(super) is_private: bool,
}

/// [`register_created_object`] for both keys of a pair. `None` if the context is gone.
pub(super) async fn register_created_pair(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: VirtualHandle,
    session: CkSessionHandle,
    keys: [NewKey; 2],
    started: Moment,
) -> Option<[u64; 2]> {
    let mgr = &ctx.context_manager;
    for key in &keys {
        mgr.note_object_minted(ctx_id, virtual_session, BackendHandle(key.object.0), started);
    }
    let handles = mgr
        .get_context(ctx_id, |c| {
            keys.map(|key| {
                let handle = c.register_object(virtual_session, BackendHandle(key.object.0));
                if !key.is_token {
                    c.record_session_object(virtual_session, handle);
                }
                c.record_created(handle, started);
                c.object_private.insert(handle, key.is_private);
                handle.0
            })
        })
        .await?;
    identify_created(ctx, ctx_id, virtual_session, session, &handles).await;
    Some(handles)
}

/// Remember by their `CKA_UNIQUE_ID` which objects this client has just created and
/// registered as `objects`. Without it, the per-object gate treats them like found
/// ones, because their numbers alone do not identify them.
async fn identify_created(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: VirtualHandle,
    session: CkSessionHandle,
    objects: &[u64],
) {
    if !ctx.token_policy.per_object_active() {
        return;
    }
    let Some((identity, label, serial)) =
        resolve_object_authz_context(ctx, ctx_id, virtual_session.0).await
    else {
        return;
    };
    if ctx.token_policy.allows_every_object(&identity, &label, &serial) {
        return;
    }
    let mgr = &ctx.context_manager;
    for &object in objects {
        let backend = mgr
            .get_context(ctx_id, |c| c.object_in_session(virtual_session, VirtualHandle(object)))
            .await
            .flatten();
        let Some(backend) = backend else { continue };
        let read = Moment::now();
        let backend = CkObjectHandle(backend.0);
        match super::authorization::fetch_object_metadata(ctx, session, backend).await {
            Some(meta) => {
                let id = meta.unique_id.clone();
                mgr.get_context(ctx_id, |c| c.identify_created(VirtualHandle(object), id)).await;
                mgr.cache_object_metadata(ctx_id, object, meta, read).await;
            }
            None => tracing::warn!(
                "cannot identify a new object: its creator may use it only if a grant lists it"
            ),
        }
    }
}

pub(super) async fn register_session_handle(
    ctx_mgr: &Arc<ContextManager>,
    ctx_id: &ClientContextId,
    backend_handle: CkSessionHandle,
    slot_id: BackendSlotId,
) -> Option<u64> {
    ctx_mgr
        .get_context(ctx_id, |ctx| ctx.register_session(BackendHandle(backend_handle.0), slot_id).0)
        .await
}

/// Register what a search in `virtual_session` returned.
///
/// The number of a private session object may go to a token object after a logout.
/// The old handle dies with its session, so such a token object gets a new one.
pub(super) async fn register_object_handles(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: u64,
    session: CkSessionHandle,
    objects: &[CkObjectHandle],
) -> Option<Vec<u64>> {
    let virtual_session = VirtualHandle(virtual_session);
    let outdated: Vec<(CkObjectHandle, VirtualHandle)> = ctx
        .context_manager
        .get_context(ctx_id, |c| {
            let old = |object: &CkObjectHandle| {
                let handle = BackendHandle(object.0);
                Some((*object, c.outdated_session_object(virtual_session, handle)?))
            };
            objects.iter().filter_map(old).collect()
        })
        .await?;
    for (object, old) in outdated {
        if backend_object_token_state(ctx, session, object).await == Some(true) {
            ctx.context_manager.get_context(ctx_id, |c| c.forget_object(old)).await;
        }
    }
    ctx.context_manager
        .get_context(ctx_id, |c| {
            let register = |object: &CkObjectHandle| {
                c.register_object(virtual_session, BackendHandle(object.0)).0
            };
            objects.iter().map(register).collect()
        })
        .await
}

/// Reconstruct a `CkInBuf` from its two wire fields.
///
/// When `null_len` is `Some(len)`, the original pointer was NULL with the
/// caller's claimed length, so we reconstruct `CkInBuf::Null { len }`.
/// Otherwise the bytes field holds the actual input data.
pub(super) fn input_from_wire(bytes: &[u8], null_len: Option<u64>) -> CkInBuf<'_> {
    match null_len {
        Some(len) => CkInBuf::Null { len },
        None => CkInBuf::Bytes(bytes),
    }
}

/// ADR-0010 sanitize_inputs gate: reject a NULL data pointer with non-zero
/// claimed length before the backend is touched. Call sites construct the
/// actual CkInBuf via input_from_wire inside the spawn_backend closure.
pub(super) fn check_sanitize(sanitize: bool, null_len: Option<u64>) -> Result<(), CkRv> {
    if sanitize && null_len.is_some_and(|len| len > 0) {
        return Err(CkRv::ARGUMENTS_BAD);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkcs11_proxy_ng_backend::Pkcs11Backend;
    use pkcs11_proxy_ng_types::{GcmParams, SslRandomData, Tls12MasterKeyDeriveParams};

    #[test]
    fn template_declares_private_object_accepts_every_bool_encoding() {
        // D6(1): the mint refusal must fire however the client encoded
        // CKA_PRIVATE=true (typed Bool, raw CK_BBOOL byte, ulong) and must
        // stay silent for false/absent/other attributes.
        let cases: Vec<(Vec<CkAttribute>, bool)> = vec![
            (
                vec![CkAttribute {
                    attr_type: CkAttributeType::PRIVATE,
                    value: Some(CkAttributeValue::Bool(true)),
                }],
                true,
            ),
            (
                vec![CkAttribute {
                    attr_type: CkAttributeType::PRIVATE,
                    value: Some(CkAttributeValue::Bytes(vec![1u8].into())),
                }],
                true,
            ),
            (
                vec![CkAttribute {
                    attr_type: CkAttributeType::PRIVATE,
                    value: Some(CkAttributeValue::Ulong(1)),
                }],
                true,
            ),
            (
                vec![CkAttribute {
                    attr_type: CkAttributeType::PRIVATE,
                    value: Some(CkAttributeValue::Bool(false)),
                }],
                false,
            ),
            (
                vec![CkAttribute {
                    attr_type: CkAttributeType::PRIVATE,
                    value: Some(CkAttributeValue::Bytes(vec![0u8].into())),
                }],
                false,
            ),
            // Only a modified client can send this.
            (
                vec![CkAttribute {
                    attr_type: CkAttributeType::PRIVATE,
                    value: Some(CkAttributeValue::NestedTemplate(vec![])),
                }],
                true,
            ),
            (vec![], false),
            (
                vec![CkAttribute {
                    attr_type: CkAttributeType::TOKEN,
                    value: Some(CkAttributeValue::Bool(true)),
                }],
                false,
            ),
        ];
        for (template, expected) in cases {
            assert_eq!(
                template_declares_private_object(&template),
                expected,
                "template {template:?}"
            );
        }
    }

    /// The provider gets the same bytes whichever wire type carried them, so a
    /// true value must be seen as true in all of them.
    #[test]
    fn template_flags_are_read_from_every_value_type() {
        type Declares = fn(&[CkAttribute]) -> bool;
        for (attr_type, declares) in [
            (CkAttributeType::PRIVATE, template_declares_private_object as Declares),
            (CkAttributeType::TOKEN, template_declares_token_object as Declares),
        ] {
            for byte in [0u8, 1] {
                for value in [
                    CkAttributeValue::Bool(byte == 1),
                    CkAttributeValue::Ulong(u64::from_ne_bytes([byte; 8])),
                    CkAttributeValue::Bytes(vec![byte].into()),
                    CkAttributeValue::String(vec![byte].into()),
                ] {
                    let template = [CkAttribute { attr_type, value: Some(value) }];
                    assert_eq!(declares(&template), byte == 1, "{template:?}");
                }
            }
        }
    }

    /// Providers differ in which of several values they use, and read only the first
    /// byte of a long one. A handle that outlives its object could name another one.
    #[test]
    fn only_a_clear_template_declares_a_token_object() {
        let no_first_byte = u64::from_ne_bytes([0, 1, 1, 1, 1, 1, 1, 0]);
        let yes = CkAttributeValue::Bool(true);
        let no = CkAttributeValue::Bool(false);
        for (values, expected) in [
            (vec![], false),
            (vec![Some(yes.clone()), Some(yes.clone())], true),
            (vec![Some(yes.clone()), Some(no.clone())], false),
            (vec![Some(no), Some(yes.clone())], false),
            (vec![Some(yes), None], false),
            (vec![Some(CkAttributeValue::Bytes(vec![0, 1].into()))], false),
            (vec![Some(CkAttributeValue::Ulong(no_first_byte))], false),
        ] {
            let attribute = |value| CkAttribute { attr_type: CkAttributeType::TOKEN, value };
            let template: Vec<_> = values.into_iter().map(attribute).collect();
            assert_eq!(template_declares_token_object(&template), expected, "{template:?}");
        }
    }

    #[test]
    fn mechanism_output_to_proto_handles_gcm() {
        let params = CkMechanismParams::Gcm(GcmParams {
            iv_bits: 96,
            iv_buffer_len: 12,
            tag_bits: 128,
            iv_presence: PointerBytes::from_legacy(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], false),
            aad_presence: PointerBytes::from_legacy(&[], false),
        });
        let proto_mech = mechanism_output_to_proto(params).expect("gcm should convert");
        // The proto Mechanism's type field should match AES_GCM.
        assert_eq!(proto_mech.mechanism_type, CkMechanismType::AES_GCM.0);
    }

    #[test]
    fn mechanism_output_to_proto_handles_tls12_master_key_derive() {
        let params = CkMechanismParams::Tls12MasterKeyDerive(Tls12MasterKeyDeriveParams {
            random_info: SslRandomData {
                client_random_presence: PointerBytes::present_copy(&[0xaa; 32]),
                server_random_presence: PointerBytes::present_copy(&[0xbb; 32]),
            },
            version_major: 3,
            version_minor: 3, // TLS 1.2
            version_is_null: false,
            prf_hash_mechanism: CkMechanismType::SHA256,
        });
        let proto_mech = mechanism_output_to_proto(params).expect("tls12 should convert");
        assert_eq!(proto_mech.mechanism_type, CkMechanismType::TLS12_MASTER_KEY_DERIVE.0);
    }

    #[test]
    fn mechanism_output_to_proto_returns_none_for_unmodeled_variant() {
        // A mechanism variant we haven't added to the match (e.g. Raw)
        // should return None so the response carries no mech_out rather
        // than panicking or sending wrong type info.
        let params = CkMechanismParams::Raw(pkcs11_proxy_ng_types::RawMechanismParams {
            data: vec![1, 2, 3].into(),
        });
        assert!(mechanism_output_to_proto(params).is_none());
    }

    #[test]
    fn configure_backend_guard_sets_values() {
        // OnceLock: first call wins. Subsequent calls in other tests are no-ops.
        configure_backend_guard(45, 128);
        // After configuration, the accessors should return *some* valid value.
        // (If another test ran first, those values win, but they are still valid.)
        assert!(backend_timeout().as_secs() > 0);
        assert!(max_concurrent_backend_calls() > 0);
    }

    #[test]
    fn backend_in_flight_initially_zero() {
        // IN_FLIGHT is a global AtomicUsize; in a fresh process it starts at 0.
        // Other tests may have modified it, so just verify the accessor works.
        let _count = backend_in_flight();
    }

    #[test]
    fn breaker_is_open_exactly_while_the_budget_is_full() {
        assert!(!breaker_open(0, 1));
        assert!(!breaker_open(199, 200));
        assert!(breaker_open(200, 200));
        assert!(breaker_open(201, 200));
    }

    #[tokio::test]
    async fn stuck_backend_call_holds_breaker_slot_until_completion() {
        // A call that outlives its timeout must KEEP its in-flight slot
        // until the FFI actually returns: the breaker has to see wedged
        // calls (a stuck token otherwise leaks unbounded blocking threads
        // and the daemon cannot self-recover). Dedicated counter + short
        // timeout keep this hermetic from the global IN_FLIGHT.
        static STUCK_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static STUCK_TEST_GAUGE: AtomicUsize = AtomicUsize::new(0);
        let (unstick_tx, unstick_rx) = std::sync::mpsc::channel::<()>();

        let result = spawn_backend_core(
            &STUCK_TEST_COUNTER,
            &STUCK_TEST_GAUGE,
            Duration::from_millis(50),
            8,
            move || {
                let _ = unstick_rx.recv();
                Ok(0u8)
            },
        )
        .await;
        assert_eq!(
            result.expect("no transport error").unwrap_err(),
            CkRv::FUNCTION_FAILED,
            "W1-L3-01: caller sees the timeout as FUNCTION_FAILED (was DEVICE_ERROR)"
        );
        assert_eq!(
            STUCK_TEST_COUNTER.load(Ordering::Relaxed),
            1,
            "the wedged call must still hold its breaker slot after timeout"
        );

        // The token unsticks: the slot frees WITHOUT a daemon restart.
        unstick_tx.send(()).expect("receiver alive");
        for _ in 0..200 {
            if STUCK_TEST_COUNTER.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            STUCK_TEST_COUNTER.load(Ordering::Relaxed),
            0,
            "slot must free once the stuck call finally returns"
        );
    }

    /// Current value of one series on the metrics page.
    fn metric(name: &str) -> u64 {
        use crate::server::resilience::{render_prometheus, snapshot};
        let text = render_prometheus(&snapshot());
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
            .unwrap_or_else(|| panic!("series {name} missing from:\n{text}"))
    }

    /// Timeouts and breaker trips must be visible on `/metrics`, not only
    /// in the log. The totals are process-global, so concurrent tests can
    /// only push them further: assert growth, not an exact delta.
    #[tokio::test]
    async fn timeout_and_breaker_trip_are_exported_as_counters() {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        static GAUGE: AtomicUsize = AtomicUsize::new(0);
        let (unstick_tx, unstick_rx) = std::sync::mpsc::channel::<()>();
        let timeouts = metric("pkcs11_proxy_backend_timeouts_total");
        let trips = metric("pkcs11_proxy_breaker_trips_total");

        let timed_out = spawn_backend_with_counters(
            &COUNTER,
            &GAUGE,
            Duration::from_millis(50),
            1,
            move || {
                let _ = unstick_rx.recv();
                Ok(())
            },
        )
        .await;
        assert_eq!(timed_out.expect("no transport error"), Err(CkRv::FUNCTION_FAILED));
        assert!(metric("pkcs11_proxy_backend_timeouts_total") > timeouts);

        // The parked call still holds the only slot, so this one trips.
        let refused =
            spawn_backend_with_counters(&COUNTER, &GAUGE, Duration::from_secs(60), 1, || Ok(()))
                .await;
        assert_eq!(refused.expect("no transport error"), Err(CkRv::HOST_MEMORY));
        assert!(metric("pkcs11_proxy_breaker_trips_total") > trips);
        unstick_tx.send(()).expect("receiver alive");
    }

    /// The stuck gauge on `/metrics` is the daemon's own stuck-call count.
    /// Uses the global counters, so only a lower bound is stable.
    #[tokio::test]
    async fn parked_call_shows_on_the_stuck_and_in_flight_gauges() {
        let (unstick_tx, unstick_rx) = std::sync::mpsc::channel::<()>();
        let timed_out = spawn_backend_with_timeout(Duration::from_millis(50), move || {
            let _ = unstick_rx.recv();
            Ok(())
        })
        .await;
        assert_eq!(timed_out.expect("no transport error"), Err(CkRv::FUNCTION_FAILED));
        assert!(metric("pkcs11_proxy_backend_stuck_calls") >= 1);
        assert!(metric("pkcs11_proxy_backend_in_flight") >= 1);
        assert!(metric("pkcs11_proxy_breaker_open") <= 1);
        unstick_tx.send(()).expect("receiver alive");
    }

    #[tokio::test]
    async fn timed_out_call_is_counted_stuck_until_it_returns() {
        // Operators must be able to distinguish "overloaded" from "token
        // wedged": a call that outlived its timeout counts as stuck until
        // the backend actually returns.
        static GAUGE_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static GAUGE_TEST_GAUGE: AtomicUsize = AtomicUsize::new(0);
        let (unstick_tx, unstick_rx) = std::sync::mpsc::channel::<()>();

        let result = spawn_backend_core(
            &GAUGE_TEST_COUNTER,
            &GAUGE_TEST_GAUGE,
            Duration::from_millis(50),
            8,
            move || {
                let _ = unstick_rx.recv();
                Ok(0u8)
            },
        )
        .await;
        assert!(result.expect("no transport error").is_err());
        assert_eq!(
            GAUGE_TEST_GAUGE.load(Ordering::Relaxed),
            1,
            "a timed-out-but-running call counts as stuck"
        );

        unstick_tx.send(()).expect("receiver alive");
        for _ in 0..200 {
            if GAUGE_TEST_GAUGE.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            GAUGE_TEST_GAUGE.load(Ordering::Relaxed),
            0,
            "gauge drops when the call returns"
        );
    }

    #[test]
    fn stuck_accounting_state_level_contract() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let gauge = AtomicUsize::new(0);
        let accounting = StuckCallAccounting::new(&gauge);
        accounting.complete();
        accounting.timeout();
        assert_eq!(gauge.load(Ordering::SeqCst), 0);

        let gauge = AtomicUsize::new(0);
        let accounting = StuckCallAccounting::new(&gauge);
        accounting.timeout();
        assert_eq!(gauge.load(Ordering::SeqCst), 1);
        accounting.complete();
        accounting.complete();
        assert_eq!(gauge.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn stuck_accounting_timeout_complete_collision_balances() {
        // Forced collisions, not sleeps: both sides enter past a barrier
        // simultaneously 500 times, so the mutex sees both orders across
        // iterations. Every pair must net to zero — any non-atomicity in
        // the handshake would leak +1 or underflow.
        use std::sync::Barrier;
        static COLLISION_GAUGE: AtomicUsize = AtomicUsize::new(0);
        for _ in 0..500 {
            let accounting = StuckCallAccounting::new(&COLLISION_GAUGE);
            let barrier = Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    barrier.wait();
                    accounting.timeout();
                });
                barrier.wait();
                accounting.complete();
            });
            assert_eq!(
                COLLISION_GAUGE.load(Ordering::SeqCst),
                0,
                "every timeout/complete collision must balance"
            );
        }
    }

    #[tokio::test]
    async fn stuck_accounting_completion_after_timeout_balances_gauge() {
        // Rendezvous-forced order: the timeout observably fires first
        // (FUNCTION_FAILED + gauge 1), then the release lets the FFI
        // return. The late completion must free both the stuck slot and
        // the breaker slot — no leaked +1 either side.
        static LATE_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static LATE_TEST_GAUGE: AtomicUsize = AtomicUsize::new(0);
        let (unstick_tx, unstick_rx) = std::sync::mpsc::channel::<()>();

        let result = spawn_backend_core(
            &LATE_TEST_COUNTER,
            &LATE_TEST_GAUGE,
            Duration::from_millis(50),
            8,
            move || {
                let _ = unstick_rx.recv();
                Ok(0u8)
            },
        )
        .await;
        assert_eq!(result.expect("no transport error").unwrap_err(), CkRv::FUNCTION_FAILED);
        assert_eq!(LATE_TEST_GAUGE.load(Ordering::Relaxed), 1);

        unstick_tx.send(()).expect("receiver alive");
        for _ in 0..400 {
            if LATE_TEST_GAUGE.load(Ordering::Relaxed) == 0
                && LATE_TEST_COUNTER.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            LATE_TEST_GAUGE.load(Ordering::Relaxed),
            0,
            "late completion releases the stuck slot"
        );
        assert_eq!(
            LATE_TEST_COUNTER.load(Ordering::Relaxed),
            0,
            "late completion releases the breaker slot"
        );
    }

    #[tokio::test]
    async fn stuck_accounting_task_panic_after_timeout_balances_gauge() {
        // The completion guard drops on task unwind: a panic after the
        // timeout published must still release the stuck slot.
        static PANIC_LATE_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static PANIC_LATE_GAUGE: AtomicUsize = AtomicUsize::new(0);
        let (unstick_tx, unstick_rx) = std::sync::mpsc::channel::<()>();

        let result = spawn_backend_core(
            &PANIC_LATE_COUNTER,
            &PANIC_LATE_GAUGE,
            Duration::from_millis(50),
            8,
            move || -> CkResult<u8> {
                let _ = unstick_rx.recv();
                panic!("T08 fixture: panic after timeout");
            },
        )
        .await;
        assert_eq!(result.expect("no transport error").unwrap_err(), CkRv::FUNCTION_FAILED);
        assert_eq!(PANIC_LATE_GAUGE.load(Ordering::Relaxed), 1);

        unstick_tx.send(()).expect("receiver alive");
        for _ in 0..400 {
            if PANIC_LATE_GAUGE.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            PANIC_LATE_GAUGE.load(Ordering::Relaxed),
            0,
            "unwind completion releases the stuck slot"
        );
    }

    #[tokio::test]
    async fn stuck_accounting_task_panic_before_timeout_never_increments() {
        // A panic before any timeout: the guard observes Running →
        // Completed, so the gauge never moves. Deterministic — the spawn
        // returns only after the task (and its guard) finished.
        static PANIC_FAST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static PANIC_FAST_GAUGE: AtomicUsize = AtomicUsize::new(0);
        let result = spawn_backend_core(
            &PANIC_FAST_COUNTER,
            &PANIC_FAST_GAUGE,
            Duration::from_secs(30),
            8,
            || -> CkResult<u8> {
                panic!("T08 fixture: panic before timeout");
            },
        )
        .await;
        assert!(result.is_err(), "blocking-task panic surfaces as Status");
        assert_eq!(PANIC_FAST_GAUGE.load(Ordering::SeqCst), 0);
        assert_eq!(PANIC_FAST_COUNTER.load(Ordering::SeqCst), 0, "breaker slot frees on panic");
    }

    #[tokio::test]
    async fn stuck_accounting_caller_cancellation_leaves_no_stuck_count() {
        // Caller cancellation drops the timeout future (no timeout() call)
        // while the task still runs: the later completion observes Running
        // → Completed, and no guard is released early.
        static CANCEL_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static CANCEL_TEST_GAUGE: AtomicUsize = AtomicUsize::new(0);
        let (unstick_tx, unstick_rx) = std::sync::mpsc::channel::<()>();

        let rpc = tokio::spawn(spawn_backend_core(
            &CANCEL_TEST_COUNTER,
            &CANCEL_TEST_GAUGE,
            Duration::from_secs(30),
            8,
            move || {
                let _ = unstick_rx.recv();
                Ok(0u8)
            },
        ));
        for _ in 0..400 {
            if CANCEL_TEST_COUNTER.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            CANCEL_TEST_COUNTER.load(Ordering::Relaxed),
            1,
            "slot acquired before cancellation"
        );

        rpc.abort();
        let aborted = rpc.await.expect_err("aborted join must err");
        assert!(aborted.is_cancelled());
        assert_eq!(
            CANCEL_TEST_COUNTER.load(Ordering::Relaxed),
            1,
            "cancellation must not release the breaker slot"
        );

        unstick_tx.send(()).expect("receiver alive");
        for _ in 0..400 {
            if CANCEL_TEST_GAUGE.load(Ordering::Relaxed) == 0
                && CANCEL_TEST_COUNTER.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(CANCEL_TEST_GAUGE.load(Ordering::Relaxed), 0);
        assert_eq!(CANCEL_TEST_COUNTER.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn fast_call_never_counts_as_stuck() {
        // Dedicated counters keep this hermetic: the global STUCK_CALLS
        // gauge is legitimately moved by concurrently running tests, so
        // asserting global quiescence flakes on loaded runners (observed
        // on win32 i686: baseline 1, end 0 after a neighbor resolved).
        static FAST_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static FAST_TEST_GAUGE: AtomicUsize = AtomicUsize::new(0);
        let result = spawn_backend_core(
            &FAST_TEST_COUNTER,
            &FAST_TEST_GAUGE,
            backend_timeout(),
            max_concurrent_backend_calls(),
            || Ok(7u8),
        )
        .await;
        assert_eq!(result.expect("no transport error").unwrap(), 7);
        assert_eq!(
            FAST_TEST_GAUGE.load(Ordering::Relaxed),
            0,
            "a fast call must never be counted stuck"
        );
    }

    #[tokio::test]
    async fn spawn_backend_returns_ok_for_fast_operation() {
        let result = spawn_backend(|| Ok(42u64)).await;
        let inner = result.expect("spawn_backend should not return Status error");
        assert_eq!(inner.unwrap(), 42);
    }

    #[tokio::test]
    async fn spawn_backend_propagates_ck_rv_error() {
        let result = spawn_backend(|| Err::<(), _>(CkRv::TOKEN_NOT_PRESENT)).await;
        let inner = result.expect("spawn_backend should not return Status error");
        assert_eq!(inner.unwrap_err(), CkRv::TOKEN_NOT_PRESENT);
    }

    #[test]
    fn backend_call_acquire_enforces_limit_without_overshoot() {
        // The guard is 'static so it can travel into blocking tasks.
        static LIMIT_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        let counter = &LIMIT_TEST_COUNTER;
        let max = 3;

        let first = try_acquire_backend_call(counter, max).expect("first slot");
        let second = try_acquire_backend_call(counter, max).expect("second slot");
        let third = try_acquire_backend_call(counter, max).expect("third slot");

        assert_eq!(counter.load(Ordering::Relaxed), max);
        assert!(try_acquire_backend_call(counter, max).is_none());
        assert_eq!(
            counter.load(Ordering::Relaxed),
            max,
            "failed acquisition must not overshoot the configured bound"
        );

        drop(second);
        assert_eq!(counter.load(Ordering::Relaxed), max - 1);

        let replacement =
            try_acquire_backend_call(counter, max).expect("slot released by dropped guard");
        assert_eq!(counter.load(Ordering::Relaxed), max);

        drop(first);
        drop(third);
        drop(replacement);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    /// Health-event classification tests use the pure
    /// `classify_backend_outcome` helper rather than driving
    /// `spawn_backend` end-to-end. The end-to-end path is exercised
    /// at runtime by `spawn_backend_health_gate` in `main.rs`; in
    /// unit tests it races on the global `HEALTH_EVENT_TX` OnceLock
    /// when other tests run in parallel.

    #[test]
    fn classify_ok_is_healthy() {
        let result: Result<CkResult<u64>, Status> = Ok(Ok(42));
        assert!(classify_backend_outcome(&result));
    }

    #[test]
    fn classify_pkcs11_application_error_is_healthy() {
        // CKR_PIN_INCORRECT, CKR_DATA_INVALID, etc. are normal
        // application-level outcomes — they must NOT trip the
        // readiness gauge, or a noisy auth user would take the
        // daemon out of rotation.
        for rv in [
            CkRv::PIN_INCORRECT,
            CkRv::DATA_INVALID,
            CkRv::MECHANISM_INVALID,
            CkRv::SESSION_HANDLE_INVALID,
            CkRv::USER_NOT_LOGGED_IN,
        ] {
            let result: Result<CkResult<()>, Status> = Ok(Err(rv));
            assert!(
                classify_backend_outcome(&result),
                "CkRv {:?} must be classified as healthy",
                rv
            );
        }
    }

    #[test]
    fn classify_backend_returned_device_error_and_token_not_present_are_healthy() {
        // M1: a backend-RETURNED CKR_DEVICE_ERROR (kryoptic's request-specific
        // catch-all) or CKR_TOKEN_NOT_PRESENT is a per-request response, not a
        // daemon-health signal — they must NOT flip readiness, or one noisy
        // client could evict the pod. The daemon's own timeout/breaker RVs
        // (FUNCTION_FAILED / HOST_MEMORY) are reported separately in
        // spawn_backend before classification.
        for rv in [CkRv::DEVICE_ERROR, CkRv::TOKEN_NOT_PRESENT] {
            let result: Result<CkResult<()>, Status> = Ok(Err(rv));
            assert!(
                classify_backend_outcome(&result),
                "backend-returned CkRv {:?} must be classified as healthy",
                rv
            );
        }
    }

    #[test]
    fn classify_genuine_hsm_down_signals_are_unhealthy() {
        // CKR_HOST_MEMORY (HSM out of memory) and CKR_DEVICE_REMOVED (HSM
        // disconnected) report that the device itself is down — not inducible
        // by one client's request shape — so they remain readiness signals.
        for rv in [CkRv::HOST_MEMORY, CkRv::DEVICE_REMOVED] {
            let result: Result<CkResult<()>, Status> = Ok(Err(rv));
            assert!(
                !classify_backend_outcome(&result),
                "CkRv {:?} must be classified as unhealthy",
                rv
            );
        }
    }

    #[test]
    fn classify_transport_status_is_unhealthy() {
        // `Err(Status)` from spawn_task means a blocking-pool panic
        // or otherwise unrecoverable backend interaction — always
        // unhealthy.
        let result: Result<CkResult<()>, Status> = Err(Status::internal("backend panicked"));
        assert!(!classify_backend_outcome(&result));
    }

    /// Q15 freeze F1: the breaker-trip exercise shared by
    /// `circuit_breaker_trips_at_limit` and the pollution regression
    /// test below, so the regression pins this exact code path. Runs on
    /// caller-provided dedicated counters — it must not touch the
    /// process-global `IN_FLIGHT` (concurrent suite tests would observe
    /// the injected exhaustion as spurious `CKR_HOST_MEMORY`, and a
    /// stale-snapshot restore could overwrite their legitimate counter
    /// changes), and each caller needs its own counters (concurrent
    /// exercise runs would otherwise collide on the pre-filled slots).
    async fn exercise_breaker_trip_at_limit(
        counter: &'static AtomicUsize,
        stuck_gauge: &'static AtomicUsize,
    ) {
        let max = 2;
        let _held = [
            try_acquire_backend_call(counter, max).expect("first slot"),
            try_acquire_backend_call(counter, max).expect("second slot"),
        ];

        let result =
            spawn_backend_with_counters(counter, stuck_gauge, Duration::from_secs(5), max, || {
                Ok(())
            })
            .await;
        let inner = result.expect("spawn_backend should not return Status error");
        assert_eq!(
            inner.unwrap_err(),
            CkRv::HOST_MEMORY,
            "W1-L3-01: breaker trip surfaces HOST_MEMORY (was DEVICE_ERROR)"
        );
    }

    #[tokio::test]
    async fn circuit_breaker_trips_at_limit() {
        static BREAKER_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static BREAKER_TEST_STUCK: AtomicUsize = AtomicUsize::new(0);
        exercise_breaker_trip_at_limit(&BREAKER_TEST_COUNTER, &BREAKER_TEST_STUCK).await;
    }

    /// Q15 freeze F1: the breaker-trip exercise must not pollute the
    /// process-global `IN_FLIGHT` gauge. A sampler thread observes the
    /// gauge while the exercise runs repeatedly on this thread; any
    /// observation at/above `max`, or any victim refusal inside such a
    /// window, proves injected exhaustion (the pre-fix exercise stores
    /// `max` into the global on every run). Post-fix the exercise
    /// touches only dedicated counters, so this test is suite-safe
    /// (legitimate global trips need 200 concurrent calls).
    #[tokio::test]
    async fn breaker_trip_exercise_does_not_pollute_global_in_flight() {
        let max = max_concurrent_backend_calls();
        let observed_max = Arc::new(AtomicBool::new(false));
        let victim_refused = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        // Sampler on a dedicated OS thread (not a tokio task:
        // `#[tokio::test]` defaults to the current-thread runtime, and
        // the exercise's trip path never suspends, so a task-local
        // sampler would starve). Tight load-loop observing the gauge;
        // on a polluted window it also attempts a genuine victim
        // acquire to prove handlers observe injected exhaustion as a
        // refusal.
        let sampler = {
            let observed_max = Arc::clone(&observed_max);
            let victim_refused = Arc::clone(&victim_refused);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if IN_FLIGHT.load(Ordering::Relaxed) >= max {
                        observed_max.store(true, Ordering::Relaxed);
                        // A real handler arriving in this window refuses.
                        // If the window already closed, the acquire may
                        // succeed — drop it at once and keep sampling.
                        if try_acquire_backend_call(&IN_FLIGHT, max).is_none() {
                            victim_refused.store(true, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            })
        };
        static POLLUTION_TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        static POLLUTION_TEST_STUCK: AtomicUsize = AtomicUsize::new(0);
        for _ in 0..20_000 {
            exercise_breaker_trip_at_limit(&POLLUTION_TEST_COUNTER, &POLLUTION_TEST_STUCK).await;
            if victim_refused.load(Ordering::Relaxed) {
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        sampler.join().expect("sampler must not panic");
        assert!(
            !observed_max.load(Ordering::Relaxed) && !victim_refused.load(Ordering::Relaxed),
            "trip exercise polluted the global gauge: observed_max={} victim_refused={}",
            observed_max.load(Ordering::Relaxed),
            victim_refused.load(Ordering::Relaxed),
        );
    }

    #[tokio::test]
    async fn resolve_two_objects_forwards_unknown_first_object_to_backend() {
        use pkcs11_proxy_ng_backend::MockBackend;
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
            Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let (session, known_object) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let session = c.register_session(
                    BackendHandle(123),
                    crate::server::slot_map::BackendSlotId(CkSlotId(7)),
                );
                let object = c.map_test_object(BackendHandle(456));
                (session, object)
            })
            .await
            .unwrap();

        let result = resolve_session_and_two_objects(&ctx, &ctx_id, session.0, 999, known_object.0)
            .await
            .unwrap();

        assert_eq!(result, (CkSessionHandle(123), CkObjectHandle(0), CkObjectHandle(456)));
    }

    #[tokio::test]
    async fn resolve_two_objects_forwards_unknown_second_object_to_backend() {
        use pkcs11_proxy_ng_backend::MockBackend;
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
            Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        let (session, known_object) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let session = c.register_session(
                    BackendHandle(123),
                    crate::server::slot_map::BackendSlotId(CkSlotId(7)),
                );
                let object = c.map_test_object(BackendHandle(456));
                (session, object)
            })
            .await
            .unwrap();

        let result = resolve_session_and_two_objects(&ctx, &ctx_id, session.0, known_object.0, 999)
            .await
            .unwrap();

        assert_eq!(result, (CkSessionHandle(123), CkObjectHandle(456), CkObjectHandle(0)));
    }

    // --- per-object gate tests (G3-PR1 Task 3) ---

    /// Build a [`TokenPolicy`] with a per-object `objects` grant allowing only
    /// the hex-encoded `allowed_uid`.
    fn per_object_policy(
        identity: &str,
        token_label: &str,
        allowed_uid_hex: &str,
    ) -> Arc<crate::server::auth::policy::TokenPolicy> {
        use crate::config::{
            AuthConfig, ExtractPolicyConfig, GrantSpec, PolicyEntry, RichGrantConfig,
            TokenAccessSpec,
        };
        Arc::new(
            crate::server::auth::policy::TokenPolicy::from_config(&AuthConfig {
                allow_all_authenticated: false,
                anonymous_principal: None,
                policy: vec![PolicyEntry {
                    identity: identity.into(),
                    tokens: TokenAccessSpec::Specific(vec![GrantSpec::Rich(RichGrantConfig {
                        token: format!("label:{token_label}"),
                        classes: None,
                        mechanisms: None,
                        extract: ExtractPolicyConfig::Allow,
                        objects: Some(vec![crate::config::ObjectAclSpec::Bare(
                            allowed_uid_hex.into(),
                        )]),
                    })]),
                }],
            })
            .expect("per-object policy must parse"),
        )
    }

    /// Build a [`TokenPolicy`] with a per-class `classes` grant (no object restriction).
    fn per_class_policy(
        identity: &str,
        token_label: &str,
        allowed_classes: Vec<&str>,
    ) -> Arc<crate::server::auth::policy::TokenPolicy> {
        use crate::config::{
            AuthConfig, ExtractPolicyConfig, GrantSpec, PolicyEntry, RichGrantConfig,
            TokenAccessSpec,
        };
        Arc::new(
            crate::server::auth::policy::TokenPolicy::from_config(&AuthConfig {
                allow_all_authenticated: false,
                anonymous_principal: None,
                policy: vec![PolicyEntry {
                    identity: identity.into(),
                    tokens: TokenAccessSpec::Specific(vec![GrantSpec::Rich(RichGrantConfig {
                        token: format!("label:{token_label}"),
                        classes: Some(allowed_classes.into_iter().map(Into::into).collect()),
                        mechanisms: None,
                        extract: ExtractPolicyConfig::Allow,
                        objects: None,
                    })]),
                }],
            })
            .expect("per-class policy must parse"),
        )
    }

    /// Set up a MockBackend with an initialized session and one object on slot 0.
    /// The object has CLASS and TOKEN set (required by `fetch_object_metadata`'s
    /// 3-element template). Returns `(ctx, ctx_id, virtual_session, virtual_object)`.
    async fn setup_per_object_test(
        policy: Arc<crate::server::auth::policy::TokenPolicy>,
        identity: Option<String>,
        uid_bytes: Option<Vec<u8>>,
    ) -> (HandlerContext, crate::server::context_manager::ClientContextId, u64, u64) {
        setup_per_object_test_with_class(
            policy,
            identity,
            uid_bytes,
            CkObjectClass::SECRET_KEY,
            false,
        )
        .await
    }

    /// Extended setup: also configures CKA_CLASS and CKA_TOKEN on the test object.
    async fn setup_per_object_test_with_class(
        policy: Arc<crate::server::auth::policy::TokenPolicy>,
        identity: Option<String>,
        uid_bytes: Option<Vec<u8>>,
        class: CkObjectClass,
        is_token: bool,
    ) -> (HandlerContext, crate::server::context_manager::ClientContextId, u64, u64) {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.initialize().unwrap();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let backend_session = mock.open_session(CkSlotId(0), flags).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();

        // Always set CLASS and TOKEN (required by fetch_object_metadata's 3-element
        // template — all conformant PKCS#11 backends expose these on every object).
        mock.set_attribute(
            backend_object,
            CkAttributeType::CLASS,
            MockAttributeSlot::Value(CkAttributeValue::Ulong(class.0)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::TOKEN,
            MockAttributeSlot::Value(CkAttributeValue::Bool(is_token)),
        );
        if let Some(uid) = uid_bytes {
            mock.set_attribute(
                backend_object,
                CkAttributeType::UNIQUE_ID,
                MockAttributeSlot::Value(CkAttributeValue::Bytes(uid.into())),
            );
        }

        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(identity).await.unwrap();

        let (virtual_session, virtual_object) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let vs = c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                );
                let vo = c.map_test_object(BackendHandle(backend_object.0));
                (vs, vo)
            })
            .await
            .unwrap();

        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = policy;
        (ctx, ctx_id, virtual_session.0, virtual_object.0)
    }

    /// The uid "aabbcc" → hex-encoded bytes [0xaa, 0xbb, 0xcc].
    const ALLOWED_UID_HEX: &str = "aabbcc";
    const ALLOWED_UID_BYTES: [u8; 3] = [0xaa, 0xbb, 0xcc];
    const OTHER_UID_BYTES: [u8; 3] = [0x11, 0x22, 0x33];
    const IDENTITY: &str = "uid=1000";

    #[tokio::test]
    async fn per_object_gate_inactive_is_transparent() {
        // When no grant has `objects`, per_object_active()==false and the gate
        // must be a zero-overhead pass-through for all objects.
        use pkcs11_proxy_ng_backend::MockBackend;
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
            Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend); // default policy: no objects
        assert!(
            !ctx.token_policy.per_object_active(),
            "default policy must have per_object_active()==false"
        );

        let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();
        let (vs, vo) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let vs = c.register_session(
                    BackendHandle(77),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                );
                let vo = c.map_test_object(BackendHandle(42));
                (vs, vo)
            })
            .await
            .unwrap();

        let (_, backend_obj) = resolve_session_and_object(&ctx, &ctx_id, vs.0, vo.0).await.unwrap();
        // Gate is inactive → real backend handle returned unchanged.
        assert_eq!(backend_obj, CkObjectHandle(42), "inactive gate must return real handle");
    }

    #[tokio::test]
    async fn t7_session_key_and_object_resolvers_agree() {
        // W1-L11-05 characterization: resolve_session_and_key and
        // resolve_session_and_object must return identical results for
        // identical inputs (ok, forward-0, unknown session, unknown
        // context). Must pass before AND after the delegation DRY.
        use pkcs11_proxy_ng_backend::MockBackend;
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
            Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend); // default policy: no grants
        let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();
        let (vs, vo) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let vs = c.register_session(
                    BackendHandle(77),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                );
                let vo = c.map_test_object(BackendHandle(42));
                (vs, vo)
            })
            .await
            .unwrap();

        // Known session + known handle: identical (session, object).
        let via_key = resolve_session_and_key(&ctx, &ctx_id, vs.0, vo.0).await;
        let via_object = resolve_session_and_object(&ctx, &ctx_id, vs.0, vo.0).await;
        assert_eq!(via_key, via_object, "ok-case results must match");
        assert_eq!(via_object.unwrap(), (CkSessionHandle(77), CkObjectHandle(42)));

        // Unknown handle: both forward CK_INVALID_HANDLE (0) to the backend.
        let via_key = resolve_session_and_key(&ctx, &ctx_id, vs.0, 9_999_999).await;
        let via_object = resolve_session_and_object(&ctx, &ctx_id, vs.0, 9_999_999).await;
        assert_eq!(via_key, via_object, "forward-0 results must match");
        assert_eq!(via_object.unwrap().1, CkObjectHandle(0));

        // Unknown session: both SESSION_HANDLE_INVALID.
        let via_key = resolve_session_and_key(&ctx, &ctx_id, 9_999_999, vo.0).await;
        let via_object = resolve_session_and_object(&ctx, &ctx_id, 9_999_999, vo.0).await;
        assert_eq!(via_key, via_object, "unknown-session errors must match");
        assert_eq!(via_object.unwrap_err(), CkRv::SESSION_HANDLE_INVALID);

        // Unknown context: both CRYPTOKI_NOT_INITIALIZED.
        let gone = ClientContextId("t7-gone".into());
        let via_key = resolve_session_and_key(&ctx, &gone, vs.0, vo.0).await;
        let via_object = resolve_session_and_object(&ctx, &gone, vs.0, vo.0).await;
        assert_eq!(via_key, via_object, "unknown-context errors must match");
        assert_eq!(via_object.unwrap_err(), CkRv::CRYPTOKI_NOT_INITIALIZED);
    }

    #[tokio::test]
    async fn t7_resolve_session_slot_login_pins_triple_read() {
        // W1-L11-16 characterization: pin the (session, slot, login-state)
        // triple read and its RV mapping. Moved here with the helper from
        // auth.rs; assertions unchanged — the single-locked-read semantics
        // must survive the shared-helper routing.
        use pkcs11_proxy_ng_backend::MockBackend;
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS]));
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

        // Unknown context → CRYPTOKI_NOT_INITIALIZED.
        let gone = ClientContextId("t7-gone".into());
        assert_eq!(
            resolve_session_slot_login(&ctx_mgr, &gone, session_vh.0).await.unwrap_err(),
            CkRv::CRYPTOKI_NOT_INITIALIZED
        );
        // Unknown session → SESSION_HANDLE_INVALID.
        assert_eq!(
            resolve_session_slot_login(&ctx_mgr, &ctx_id, 9_999_999).await.unwrap_err(),
            CkRv::SESSION_HANDLE_INVALID
        );
        // Known session, nobody logged in → (backend session, slot, None).
        assert_eq!(
            resolve_session_slot_login(&ctx_mgr, &ctx_id, session_vh.0).await.unwrap(),
            (CkSessionHandle(backend_session.0), backend_slot, None)
        );
        // Logged-in slot → current login state is reported.
        ctx_mgr
            .get_context(&ctx_id, |ctx| {
                ctx.login_state.insert(backend_slot, LoginState::User);
            })
            .await;
        assert_eq!(
            resolve_session_slot_login(&ctx_mgr, &ctx_id, session_vh.0).await.unwrap(),
            (CkSessionHandle(backend_session.0), backend_slot, Some(LoginState::User))
        );
    }

    #[tokio::test]
    async fn per_object_gate_allows_permitted_object() {
        // Principal P is allowed only objects with unique_id ALLOWED_UID.
        // Using an object with that uid must return the real backend handle.
        let policy = per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);
        let (ctx, ctx_id, vs, vo) =
            setup_per_object_test(policy, Some(IDENTITY.into()), Some(ALLOWED_UID_BYTES.to_vec()))
                .await;

        let (_, backend_obj) = resolve_session_and_object(&ctx, &ctx_id, vs, vo).await.unwrap();
        assert_ne!(
            backend_obj,
            CkObjectHandle(0),
            "permitted object must return the real backend handle"
        );
    }

    #[tokio::test]
    async fn per_object_gate_denied_object_identical_to_nonexistent() {
        // The invisible-denial contract (ADR-0012 §G3): using an object whose
        // unique_id is NOT in the allowed list must produce CkObjectHandle(0),
        // byte-for-byte identical to what a genuinely-nonexistent handle produces.
        // The test also verifies that no audit sink fires (ctx.audit is None).
        let policy = per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);
        // Object exists in the backend but has a DIFFERENT unique_id.
        let (ctx, ctx_id, vs, vo) =
            setup_per_object_test(policy, Some(IDENTITY.into()), Some(OTHER_UID_BYTES.to_vec()))
                .await;

        // Denied object: unique_id ∉ allowed list → CkObjectHandle(0).
        let (_, denied_backend_obj) =
            resolve_session_and_object(&ctx, &ctx_id, vs, vo).await.unwrap();

        // Nonexistent-handle path: resolve a virtual handle that is not in the map.
        let (_, nonexistent_backend_obj) =
            resolve_session_and_object(&ctx, &ctx_id, vs, 9_999_999).await.unwrap();

        assert_eq!(
            denied_backend_obj, nonexistent_backend_obj,
            "denied object and nonexistent object must produce the SAME backend handle (invisible denial)"
        );
        assert_eq!(
            denied_backend_obj,
            CkObjectHandle(0),
            "both paths must produce the not-found sentinel CkObjectHandle(0)"
        );
        // No audit sink is wired in for_test, guaranteeing no distinct audit record.
        assert!(
            ctx.audit.is_none(),
            "test context must have no audit sink (invisible-denial: no audit on deny)"
        );
    }

    #[tokio::test]
    async fn per_object_gate_fail_closed_on_empty_unique_id() {
        // Fail-closed: a real object with an absent/empty CKA_UNIQUE_ID must be
        // denied (handle 0), even though the backend handle is non-zero.
        let policy = per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);
        // uid_bytes=None → no CKA_UNIQUE_ID set on the object.
        let (ctx, ctx_id, vs, vo) =
            setup_per_object_test(policy, Some(IDENTITY.into()), None).await;

        let (_, backend_obj) = resolve_session_and_object(&ctx, &ctx_id, vs, vo).await.unwrap();
        assert_eq!(
            backend_obj,
            CkObjectHandle(0),
            "object with no CKA_UNIQUE_ID must be denied (handle 0)"
        );
    }

    // --- per-class gate tests (G3-PR3 Task 1) ---

    #[tokio::test]
    async fn per_class_gate_denies_wrong_class() {
        // A principal confined to SECRET_KEY objects must not use a PUBLIC_KEY object.
        // The denial must be byte-identical to a non-existent object (invisible denial).
        let policy = per_class_policy(IDENTITY, "MockToken", vec!["secret_key"]);
        let uid = ALLOWED_UID_BYTES.to_vec(); // uid is valid; only class is wrong
        let (ctx, ctx_id, vs, vo) = setup_per_object_test_with_class(
            policy,
            Some(IDENTITY.into()),
            Some(uid),
            CkObjectClass::PUBLIC_KEY, // wrong class — principal is restricted to SECRET_KEY
            false,
        )
        .await;

        let (_, backend_obj) = resolve_session_and_object(&ctx, &ctx_id, vs, vo).await.unwrap();
        assert_eq!(
            backend_obj,
            CkObjectHandle(0),
            "PUBLIC_KEY object must be denied for a principal confined to secret_key"
        );
    }

    #[tokio::test]
    async fn per_class_gate_allows_correct_class() {
        // A principal confined to SECRET_KEY objects CAN use a SECRET_KEY object.
        let policy = per_class_policy(IDENTITY, "MockToken", vec!["secret_key"]);
        let uid = ALLOWED_UID_BYTES.to_vec();
        let (ctx, ctx_id, vs, vo) = setup_per_object_test_with_class(
            policy,
            Some(IDENTITY.into()),
            Some(uid),
            CkObjectClass::SECRET_KEY, // correct class
            false,
        )
        .await;

        let (_, backend_obj) = resolve_session_and_object(&ctx, &ctx_id, vs, vo).await.unwrap();
        assert_ne!(
            backend_obj,
            CkObjectHandle(0),
            "SECRET_KEY object must be allowed for a principal confined to secret_key"
        );
    }

    #[tokio::test]
    async fn per_class_gate_inactive_is_transparent() {
        // When no grant has `classes`, per_class_active()==false and the gate must
        // not perform any class check. Use per_object_inactive policy (no objects,
        // no classes) to verify the gate is skipped entirely.
        use pkcs11_proxy_ng_backend::MockBackend;
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> =
            Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        let ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        assert!(
            !ctx.token_policy.per_class_active(),
            "default policy must have per_class_active()==false"
        );

        let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();
        let (vs, vo) = ctx_mgr
            .get_context(&ctx_id, |c| {
                let vs = c.register_session(
                    BackendHandle(77),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                );
                let vo = c.map_test_object(BackendHandle(42));
                (vs, vo)
            })
            .await
            .unwrap();

        let (_, backend_obj) = resolve_session_and_object(&ctx, &ctx_id, vs.0, vo.0).await.unwrap();
        // Gate is inactive → real backend handle returned unchanged.
        assert_eq!(backend_obj, CkObjectHandle(42), "inactive class gate must return real handle");
    }

    /// Another program can delete a token object, and the provider may give its number
    /// to a new one. Neither a search nor having created the old object says anything
    /// about the new one.
    #[tokio::test]
    async fn a_replaced_token_object_needs_its_own_approval() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let by_id = || per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);
        let by_class = || per_class_policy(IDENTITY, "MockToken", vec!["secret_key"]);
        for (policy, created) in [(by_id(), false), (by_id(), true), (by_class(), false)] {
            let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
            mock.initialize().unwrap();
            let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
            let session = mock.open_session(CkSlotId(0), flags).unwrap();
            let object = mock.create_object(session, Some(&[])).unwrap();
            let describe = |id: &[u8], class: CkObjectClass| {
                for (attribute, value) in [
                    (CkAttributeType::TOKEN, CkAttributeValue::Bool(true)),
                    (CkAttributeType::PRIVATE, CkAttributeValue::Bool(false)),
                    (CkAttributeType::CLASS, CkAttributeValue::Ulong(class.0)),
                    (CkAttributeType::UNIQUE_ID, CkAttributeValue::Bytes(id.to_vec().into())),
                ] {
                    mock.set_attribute(object, attribute, MockAttributeSlot::Value(value));
                }
            };
            let first_id = if created { [7, 7, 7] } else { ALLOWED_UID_BYTES };
            describe(&first_id, CkObjectClass::SECRET_KEY);

            let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
            let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
            ctx_mgr.register_slot(slot).await;
            ctx_mgr.cache_token_info(slot, "MockToken".into(), "0001".into());
            let client = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();
            let backend: Arc<dyn Pkcs11Backend> = mock.clone();
            let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
            ctx.token_policy = policy;
            let virtual_session = ctx_mgr
                .get_context(&client, |c| c.register_session(BackendHandle(session.0), slot))
                .await
                .unwrap();
            let handle = if created {
                register_created_object(
                    &ctx,
                    &client,
                    virtual_session,
                    session,
                    object,
                    true,
                    false,
                    Moment::now(),
                )
                .await
            } else {
                register_object_handles(&ctx, &client, virtual_session.0, session, &[object])
                    .await
                    .unwrap()[0]
            };
            let used = async || {
                resolve_session_and_object(&ctx, &client, virtual_session.0, handle)
                    .await
                    .unwrap()
                    .1
            };
            assert_eq!(used().await, object, "created={created}");
            describe(&OTHER_UID_BYTES, CkObjectClass::PRIVATE_KEY);
            assert_eq!(used().await, CkObjectHandle(0), "created={created}");
            describe(&first_id, CkObjectClass::SECRET_KEY);
            assert_eq!(used().await, object, "created={created}");
        }
    }

    // --- minted-object ACL inheritance tests (G3-PR3 Task 2) ---

    /// A confined principal can use a key it just GENERATED, even when the
    /// backend-assigned CKA_UNIQUE_ID is not in its pre-configured objects list.
    /// This is the core usability regression described in G3-PR3 Task 2.
    #[tokio::test]
    async fn minted_object_usable_by_creator_despite_uid_not_in_list() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        // Policy: principal may only use ALLOWED_UID objects.
        let policy = per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);

        // Create a backend object whose UID is OTHER_UID (NOT in the allowed list).
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.initialize().unwrap();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let backend_session = mock.open_session(CkSlotId(0), flags).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();
        mock.set_attribute(
            backend_object,
            CkAttributeType::CLASS,
            MockAttributeSlot::Value(CkAttributeValue::Ulong(CkObjectClass::SECRET_KEY.0)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::TOKEN,
            MockAttributeSlot::Value(CkAttributeValue::Bool(false)),
        );
        // UID is NOT in the allowed list.
        mock.set_attribute(
            backend_object,
            CkAttributeType::UNIQUE_ID,
            MockAttributeSlot::Value(CkAttributeValue::Bytes(OTHER_UID_BYTES.to_vec().into())),
        );

        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();

        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |c| {
                c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();

        // Register via the MINTING path (register_session_object_handle), which
        // inserts the virtual handle into created_objects.
        let virtual_object_raw = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            backend_object,
            false, // session object
            None,  // privacy unknown (fixture bypasses real minting)
            Moment::now(),
        )
        .await;
        assert_ne!(virtual_object_raw, 0, "minting registration must return a non-zero handle");

        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = policy;
        identify_created(&ctx, &ctx_id, virtual_session, backend_session, &[virtual_object_raw])
            .await;

        // Despite uid NOT being in the allowed list, the creator must be allowed.
        let (_, backend_obj) =
            resolve_session_and_object(&ctx, &ctx_id, virtual_session.0, virtual_object_raw)
                .await
                .unwrap();
        assert_ne!(
            backend_obj,
            CkObjectHandle(0),
            "confined creator must be able to use a key it minted, even if uid ∉ allowed list"
        );
        assert_eq!(
            backend_obj.0, backend_object.0,
            "creator must receive the REAL backend handle, not a substitute"
        );
    }

    /// A found (non-minted) object whose uid is NOT in the principal's objects
    /// list must STILL be denied — the creator bypass does not affect find results.
    #[tokio::test]
    async fn found_object_not_in_list_still_denied() {
        // Reuse the existing setup helper: it uses object_handles.insert directly
        // (not the minting path), so the object is NOT in created_objects.
        let policy = per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);
        let (ctx, ctx_id, vs, vo) =
            setup_per_object_test(policy, Some(IDENTITY.into()), Some(OTHER_UID_BYTES.to_vec()))
                .await;

        let (_, backend_obj) = resolve_session_and_object(&ctx, &ctx_id, vs, vo).await.unwrap();
        assert_eq!(
            backend_obj,
            CkObjectHandle(0),
            "found object with uid ∉ allowed list must still be denied (gate unchanged for non-minted)"
        );
    }

    /// Cross-context: context A mints an object; the same backend object
    /// surfaced to context B (B did NOT mint it) must be gated by B's own
    /// policy — B's created_objects set is empty for this object.
    #[tokio::test]
    async fn minted_object_cross_context_still_gated() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let policy_a = per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);
        let policy_b = per_object_policy("uid=9999", "MockToken", ALLOWED_UID_HEX);

        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.initialize().unwrap();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let backend_session = mock.open_session(CkSlotId(0), flags).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();
        mock.set_attribute(
            backend_object,
            CkAttributeType::CLASS,
            MockAttributeSlot::Value(CkAttributeValue::Ulong(CkObjectClass::SECRET_KEY.0)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::TOKEN,
            MockAttributeSlot::Value(CkAttributeValue::Bool(false)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::UNIQUE_ID,
            MockAttributeSlot::Value(CkAttributeValue::Bytes(OTHER_UID_BYTES.to_vec().into())),
        );

        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );

        // Context A: IDENTITY mints the object.
        let ctx_id_a = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();
        let vs_a = ctx_mgr
            .get_context(&ctx_id_a, |c| {
                c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();
        let vo_a_raw = register_session_object_handle(
            &ctx_mgr,
            &ctx_id_a,
            vs_a,
            backend_object,
            false,
            None,
            Moment::now(),
        )
        .await;

        // Context B: uid=9999 sees the SAME backend object (e.g. via an out-of-band
        // find) but did NOT mint it — registered via direct insert, not minting.
        let ctx_id_b = ctx_mgr.create_context(Some("uid=9999".into())).await.unwrap();
        let vo_b_raw = ctx_mgr
            .get_context(&ctx_id_b, |c| {
                let vs_b = c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                );
                // B registers the handle as a find result (NOT via register_session_object_handle).
                let vo_b = c.map_test_object(BackendHandle(backend_object.0));
                (vs_b.0, vo_b.0)
            })
            .await
            .unwrap();

        // Context A's gate: creator → allow.
        let mut ctx_a = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx_a.token_policy = policy_a;
        identify_created(&ctx_a, &ctx_id_a, vs_a, backend_session, &[vo_a_raw]).await;
        let (_, result_a) =
            resolve_session_and_object(&ctx_a, &ctx_id_a, vs_a.0, vo_a_raw).await.unwrap();
        assert_ne!(
            result_a,
            CkObjectHandle(0),
            "context A (creator) must be allowed to use the minted object"
        );

        // Context B's gate: did not mint → uid NOT in list → deny.
        let mut ctx_b = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx_b.token_policy = policy_b;
        let (_, result_b) =
            resolve_session_and_object(&ctx_b, &ctx_id_b, vo_b_raw.0, vo_b_raw.1).await.unwrap();
        assert_eq!(
            result_b,
            CkObjectHandle(0),
            "context B (non-creator) must be denied for an object it did not mint"
        );
    }

    /// After the minting session closes, the created-set entry must be gone
    /// (no stale created-status on handle reuse).
    #[tokio::test]
    async fn minted_object_created_status_gone_after_session_close() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.initialize().unwrap();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let backend_session = mock.open_session(CkSlotId(0), flags).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();
        mock.set_attribute(
            backend_object,
            CkAttributeType::CLASS,
            MockAttributeSlot::Value(CkAttributeValue::Ulong(CkObjectClass::SECRET_KEY.0)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::TOKEN,
            MockAttributeSlot::Value(CkAttributeValue::Bool(false)), // session object
        );

        let _backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();

        let vs = ctx_mgr
            .get_context(&ctx_id, |c| {
                c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();

        let vo_raw = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            vs,
            backend_object,
            false,
            None,
            Moment::now(),
        )
        .await;

        // Verify the object is in the created set before session close.
        let created_before = ctx_mgr.created_object(&ctx_id, vo_raw).await.is_some();
        assert!(created_before, "object must be in created_objects immediately after minting");

        // Close the session — this removes session objects and their created-set entries.
        ctx_mgr
            .get_context(&ctx_id, |c| {
                c.remove_session(vs);
            })
            .await;

        // After session close the virtual handle and its created-status must be gone.
        let created_after = ctx_mgr.created_object(&ctx_id, vo_raw).await.is_some();
        assert!(
            !created_after,
            "created_objects entry must be evicted on session close (no stale created-status)"
        );
    }

    fn no_clients() -> Arc<ContextManager> {
        Arc::new(ContextManager::new(Duration::from_secs(60), 0))
    }

    /// A client with a class grant cancels C_CreateObject. A search in another thread
    /// returns the new token key before the cleanup destroys it. What was read about
    /// that key must not count for the object that gets its number.
    #[tokio::test]
    async fn a_late_destroy_drops_what_a_search_learned() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.set_handle_recycling(true);
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let session = mock.open_session(CkSlotId(0), flags).unwrap();
        let slot = crate::server::slot_map::BackendSlotId(CkSlotId(0));
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(slot).await;
        ctx_mgr.cache_token_info(slot, "MockToken".into(), "0001".into());
        let client = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();
        let virtual_session = ctx_mgr
            .get_context(&client, |c| c.register_session(BackendHandle(session.0), slot).0)
            .await
            .unwrap();
        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = per_class_policy(IDENTITY, "MockToken", vec!["secret_key"]);
        let is_token_object_of = |object, class: CkObjectClass| {
            let class = MockAttributeSlot::Value(CkAttributeValue::Ulong(class.0));
            mock.set_attribute(object, CkAttributeType::CLASS, class);
            let token = MockAttributeSlot::Value(CkAttributeValue::Bool(true));
            mock.set_attribute(object, CkAttributeType::TOKEN, token);
        };

        // The handler of C_CreateObject, cancelled while the provider works.
        let (tx, owner) = ObjectMintCompletionOwner::arm_for_session(&ctx_mgr, &backend, session);
        drop(owner);
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let late = mock.create_object(session, Some(&[])).unwrap();
        let captured = capture.captured();
        drop(capture);
        is_token_object_of(late, CkObjectClass::SECRET_KEY);
        // A search in another thread returns the key, and the client uses it.
        let found = register_object_handles(&ctx, &client, virtual_session, session, &[late])
            .await
            .unwrap()[0];
        let (_, used) =
            resolve_session_and_object(&ctx, &client, virtual_session, found).await.unwrap();
        assert_eq!(used, late, "setup: the grant allows this key");
        // The background task destroys the key. A denied object gets the number.
        tx.send(Ok(LateMintedObjects::from_captured(session, [late], &captured)))
            .expect("settler awaiting");
        while mock.live_object_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mock.create_object(session, Some(&[])).unwrap(), late, "setup: number reused");
        is_token_object_of(late, CkObjectClass::PRIVATE_KEY);

        let (_, used) =
            resolve_session_and_object(&ctx, &client, virtual_session, found).await.unwrap();
        assert_eq!(used, CkObjectHandle(0), "the grant denies private keys");
    }

    /// A client may use what it created until its login ends, also if the creation was
    /// still running at that moment: the number may name another object already.
    #[tokio::test]
    async fn an_object_created_across_the_end_of_a_login_has_no_created_status() {
        let mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let backend: Arc<dyn Pkcs11Backend> =
            Arc::new(pkcs11_proxy_ng_backend::MockBackend::new(vec![], vec![]));
        let ctx = HandlerContext::for_test(&mgr, &backend);
        let ctx_id = mgr.create_context(None).await.unwrap();
        let slots = [BackendSlotId(CkSlotId(1)), BackendSlotId(CkSlotId(2))];
        let sessions = mgr
            .get_context(&ctx_id, |ctx| {
                slots.map(|slot| ctx.register_session(BackendHandle(slot.0.0), slot))
            })
            .await
            .unwrap();
        let before = Moment::now();
        mgr.get_context(&ctx_id, |ctx| ctx.login_ended(slots[0])).await;
        let after = Moment::now();

        let cases =
            [(sessions[0], before, false), (sessions[0], after, true), (sessions[1], before, true)];
        for (case, (session, started, created)) in cases.into_iter().enumerate() {
            let number = |n: u64| CkObjectHandle(case as u64 * 10 + n);
            let one = register_session_object_handle(
                &mgr,
                &ctx_id,
                session,
                number(1),
                true,
                None,
                started,
            )
            .await;
            let key = |n, is_private| NewKey { object: number(n), is_token: true, is_private };
            let keys = [key(2, false), key(3, true)];
            let [public, private] =
                register_created_pair(&ctx, &ctx_id, session, CkSessionHandle(1), keys, started)
                    .await
                    .unwrap();
            for object in [one, public, private] {
                assert_ne!(object, 0);
                let known = mgr.created_object(&ctx_id, object).await.is_some();
                assert_eq!(known, created, "case {case}");
            }
        }
    }

    // --- I3/M1: created-object class-gate + no-metadata-fetch for uid-only ---

    /// I3 fix: a principal confined to SECRET_KEY objects cannot use a
    /// PRIVATE_KEY it just minted — the class gate still applies for created objects
    /// when `per_class_active()` is true.
    #[tokio::test]
    async fn i3_minted_private_key_denied_when_class_confined_to_secret_key() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let policy = per_class_policy(IDENTITY, "MockToken", vec!["secret_key"]);
        assert!(policy.per_class_active(), "per_class_active must be true");

        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.initialize().unwrap();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let backend_session = mock.open_session(CkSlotId(0), flags).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();
        // PRIVATE_KEY — denied class.
        mock.set_attribute(
            backend_object,
            CkAttributeType::CLASS,
            MockAttributeSlot::Value(CkAttributeValue::Ulong(CkObjectClass::PRIVATE_KEY.0)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::TOKEN,
            MockAttributeSlot::Value(CkAttributeValue::Bool(false)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::UNIQUE_ID,
            MockAttributeSlot::Value(CkAttributeValue::Bytes(OTHER_UID_BYTES.to_vec().into())),
        );

        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();

        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |c| {
                c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();

        // Register via the MINTING path so object is in created_objects.
        let vo_raw = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            backend_object,
            false,
            None,
            Moment::now(),
        )
        .await;

        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = policy;

        let (_, backend_obj) =
            resolve_session_and_object(&ctx, &ctx_id, virtual_session.0, vo_raw).await.unwrap();
        assert_eq!(
            backend_obj,
            CkObjectHandle(0),
            "I3: creator of a PRIVATE_KEY must be denied by class gate (confined to secret_key)"
        );
    }

    /// I3 fix: a principal confined to SECRET_KEY CAN use a SECRET_KEY it minted.
    #[tokio::test]
    async fn i3_minted_secret_key_allowed_when_class_confined_to_secret_key() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let policy = per_class_policy(IDENTITY, "MockToken", vec!["secret_key"]);

        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.initialize().unwrap();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let backend_session = mock.open_session(CkSlotId(0), flags).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();
        // SECRET_KEY — allowed class.
        mock.set_attribute(
            backend_object,
            CkAttributeType::CLASS,
            MockAttributeSlot::Value(CkAttributeValue::Ulong(CkObjectClass::SECRET_KEY.0)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::TOKEN,
            MockAttributeSlot::Value(CkAttributeValue::Bool(false)),
        );
        mock.set_attribute(
            backend_object,
            CkAttributeType::UNIQUE_ID,
            MockAttributeSlot::Value(CkAttributeValue::Bytes(OTHER_UID_BYTES.to_vec().into())),
        );

        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();

        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |c| {
                c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();

        let vo_raw = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            backend_object,
            false,
            None,
            Moment::now(),
        )
        .await;

        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = policy;

        let (_, backend_obj) =
            resolve_session_and_object(&ctx, &ctx_id, virtual_session.0, vo_raw).await.unwrap();
        assert_ne!(
            backend_obj,
            CkObjectHandle(0),
            "I3: creator of a SECRET_KEY must be allowed by class gate (confined to secret_key)"
        );
        assert_eq!(backend_obj.0, backend_object.0, "I3: must receive the real backend handle");
    }

    /// A confined client can also use its new objects when the provider has no
    /// `CKA_UNIQUE_ID` for them.
    #[tokio::test]
    async fn minted_object_without_a_unique_id_is_usable_by_its_creator() {
        use pkcs11_proxy_ng_backend::{MockBackend, mock::MockAttributeSlot};
        let policy = per_object_policy(IDENTITY, "MockToken", ALLOWED_UID_HEX);

        let mock = Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![]));
        mock.initialize().unwrap();
        let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
        let backend_session = mock.open_session(CkSlotId(0), flags).unwrap();
        let backend_object = mock.create_object(backend_session, Some(&[])).unwrap();
        for (attribute, value) in [
            (CkAttributeType::CLASS, CkAttributeValue::Ulong(CkObjectClass::SECRET_KEY.0)),
            (CkAttributeType::TOKEN, CkAttributeValue::Bool(true)),
        ] {
            mock.set_attribute(backend_object, attribute, MockAttributeSlot::Value(value));
        }

        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock;
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(60), 0));
        ctx_mgr.register_slot(crate::server::slot_map::BackendSlotId(CkSlotId(0))).await;
        ctx_mgr.cache_token_info(
            crate::server::slot_map::BackendSlotId(CkSlotId(0)),
            "MockToken".into(),
            "0001".into(),
        );
        let ctx_id = ctx_mgr.create_context(Some(IDENTITY.into())).await.unwrap();

        let virtual_session = ctx_mgr
            .get_context(&ctx_id, |c| {
                c.register_session(
                    BackendHandle(backend_session.0),
                    crate::server::slot_map::BackendSlotId(CkSlotId(0)),
                )
            })
            .await
            .unwrap();

        // Register via MINTING path (created_objects entry).
        let vo_raw = register_session_object_handle(
            &ctx_mgr,
            &ctx_id,
            virtual_session,
            backend_object,
            false,
            None,
            Moment::now(),
        )
        .await;

        let mut ctx = HandlerContext::for_test(&ctx_mgr, &backend);
        ctx.token_policy = policy;
        identify_created(&ctx, &ctx_id, virtual_session, backend_session, &[vo_raw]).await;

        let (_, backend_obj) =
            resolve_session_and_object(&ctx, &ctx_id, virtual_session.0, vo_raw).await.unwrap();
        assert_ne!(backend_obj, CkObjectHandle(0), "the creator may use the object");
        assert_eq!(backend_obj.0, backend_object.0, "must receive the real backend handle");
    }

    // --- Login-lock timeout tests ---

    /// Verify that a timed acquisition fires when the lock is held by another
    /// holder. This is the core DoS-bound property: a slow/wedged backend
    /// login on one session must not queue other tenants indefinitely.
    #[tokio::test]
    async fn login_lock_timeout_fires_when_lock_is_held() {
        let mutex = Arc::new(tokio::sync::Mutex::new(()));
        // Simulate a tenant that holds the login lock (e.g. wedged backend call).
        let _held = mutex.lock().await;
        // A very short timeout must fire because the lock is held.
        let result = tokio::time::timeout(Duration::from_millis(10), mutex.lock()).await;
        assert!(
            result.is_err(),
            "timed lock acquisition must time out when the lock is already held"
        );
    }

    /// Verify that a timed acquisition succeeds when the lock is free. This
    /// ensures the 10-second default does not trip normal (uncontended) login.
    #[tokio::test]
    async fn login_lock_timeout_succeeds_when_lock_is_free() {
        let mutex = Arc::new(tokio::sync::Mutex::new(()));
        // Lock is uncontended — acquisition must succeed before any timeout.
        let result = tokio::time::timeout(Duration::from_millis(10), mutex.lock()).await;
        assert!(result.is_ok(), "timed lock acquisition must succeed when the lock is uncontended");
    }

    #[test]
    fn configure_login_lock_timeout_and_getter_round_trip() {
        // OnceLock: the first call in this process wins; subsequent calls are
        // no-ops. We verify only that the getter returns a positive duration
        // regardless of which test ran first.
        configure_login_lock_timeout(7);
        assert!(
            login_lock_timeout().as_millis() > 0,
            "login_lock_timeout() must return a positive duration"
        );
    }

    // --- Q08/MAINT-04: isolated first-write/exact-value configuration tests ---
    //
    // `configure_backend_guard` / `configure_login_lock_timeout` write
    // process-global `OnceLock`s: the first call in the process wins and
    // later calls are silent no-ops. In-process assertions can therefore
    // only check positivity (whatever another test configured first also
    // satisfies them) — which a disconnected no-op setter satisfies too.
    // The cases below run in a FRESH child process (this same test binary
    // re-executed with `--exact`), where no earlier call exists, so exact
    // values, defaults, and first-write-wins are pinned, and the real
    // `acquire_slot_login_lock` helper runs under a known short bound.
    // Each child body is gated on its env var and returns immediately in
    // a normal suite run; the parent spawns the child and asserts its
    // exit status, quoting the child's output on failure.

    /// Full test name as libtest prints/matches it (the crate-name segment
    /// that `module_path!()` carries is omitted).
    fn q08_child_name(short: &str) -> String {
        let path = match module_path!().split_once("::") {
            Some((_, rest)) => rest,
            None => module_path!(),
        };
        format!("{path}::{short}")
    }

    /// Re-execute this test binary in a fresh process for exactly
    /// `child_test`, with `env_key` set so the child body runs its
    /// assertions. Fails with the child's captured output when the child
    /// fails, hangs, or runs anything but its one test to green (libtest
    /// exits 0 even when `--exact` matches nothing, so the exit status
    /// alone would let a renamed child silently remove coverage).
    fn run_q08_child(child_test: &str, env_key: &str) {
        use std::process::Stdio;
        let exe = std::env::current_exe().expect("current test executable");
        let mut child = std::process::Command::new(exe)
            .args(["--exact", child_test, "--nocapture"])
            .env(env_key, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn isolated child test");
        // Bounded wait: a hung child fails instead of hanging the suite
        // (children finish in ~1s; the deadline is a hang guard, not a
        // bound pin). Child output is harness lines only, far below pipe
        // capacity, so polling `try_wait` cannot deadlock on a full pipe;
        // the output is drained at reap time.
        let start = Instant::now();
        let deadline = Duration::from_secs(30);
        let output = loop {
            match child.try_wait().expect("poll isolated child test") {
                Some(_) => break child.wait_with_output().expect("reap isolated child test"),
                None if start.elapsed() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                None => {
                    let _ = child.kill();
                    let output = child.wait_with_output().expect("reap timed-out child test");
                    panic!(
                        "isolated child {child_test} timed out after {deadline:?}:\n--- stdout ---\n{}\n--- stderr ---\n{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr),
                    );
                }
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "isolated child {child_test} failed (exit {}):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
            output.status,
        );
        assert!(
            child_ran_one_passing_test(&stdout),
            "isolated child {child_test} did not run exactly one passing test \
             (renamed child, or libtest summary drift — update the guard):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        );
    }

    /// Whether the child's captured stdout proves its one test ran to
    /// green. Matches the libtest summary line (`test result: ok.
    /// 1 passed; 0 failed; ...`), whose shape is pinned by
    /// `q08_child_output_guard_rejects_vacuous_runs` below; a toolchain
    /// that changes the summary fails loud here, never silently.
    fn child_ran_one_passing_test(stdout: &str) -> bool {
        stdout.contains("1 passed; 0 failed")
    }

    /// The child-output guard must reject vacuous and failed runs:
    /// libtest exits 0 with `0 passed` when `--exact` matches nothing, so
    /// the `1 passed; 0 failed` summary line (not the exit status) proves
    /// the child's assertion body executed.
    #[test]
    fn q08_child_output_guard_rejects_vacuous_runs() {
        // Unmatched `--exact`: exit 0, zero tests ran — must reject.
        assert!(!child_ran_one_passing_test(
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1009 filtered out; finished in 0.00s\n"
        ));
        // The one test ran and failed — must reject.
        assert!(!child_ran_one_passing_test(
            "test server::grpc_service::service_utils::tests::q08_child_exact_values ... FAILED\ntest result: FAILED. 0 passed; 1 failed;\n"
        ));
        // The one test ran to green — must accept.
        assert!(child_ran_one_passing_test(
            "test server::grpc_service::service_utils::tests::q08_child_exact_values ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1008 filtered out; finished in 0.00s\n"
        ));
    }

    #[test]
    fn q08_child_config_defaults() {
        if std::env::var("Q08_CHILD_CONFIG_DEFAULTS").is_err() {
            return;
        }
        // Fresh process, no configure call: documented defaults apply.
        assert_eq!(backend_timeout(), Duration::from_secs(30), "default backend timeout");
        assert_eq!(max_concurrent_backend_calls(), 200, "default backend call cap");
        assert_eq!(login_lock_timeout(), Duration::from_secs(10), "default login-lock timeout");
    }

    #[test]
    fn q08_config_defaults_in_fresh_process() {
        run_q08_child(&q08_child_name("q08_child_config_defaults"), "Q08_CHILD_CONFIG_DEFAULTS");
    }

    #[test]
    fn q08_child_exact_values() {
        if std::env::var("Q08_CHILD_EXACT_VALUES").is_err() {
            return;
        }
        // First initialization in a fresh process yields exactly the
        // requested values (a no-op setter leaves the defaults instead).
        configure_backend_guard(45, 128);
        configure_login_lock_timeout(7);
        assert_eq!(backend_timeout(), Duration::from_secs(45), "configured backend timeout");
        assert_eq!(max_concurrent_backend_calls(), 128, "configured backend call cap");
        assert_eq!(login_lock_timeout(), Duration::from_secs(7), "configured login-lock timeout");
    }

    #[test]
    fn q08_exact_values_in_fresh_process() {
        run_q08_child(&q08_child_name("q08_child_exact_values"), "Q08_CHILD_EXACT_VALUES");
    }

    #[test]
    fn q08_child_first_write_wins() {
        if std::env::var("Q08_CHILD_FIRST_WRITE_WINS").is_err() {
            return;
        }
        // First initialization wins (AI-02 one-time process contract);
        // subsequent incompatible initialization leaves values unchanged.
        configure_backend_guard(45, 128);
        configure_backend_guard(1, 1);
        assert_eq!(backend_timeout(), Duration::from_secs(45), "first backend timeout wins");
        assert_eq!(max_concurrent_backend_calls(), 128, "first backend call cap wins");
        configure_login_lock_timeout(7);
        configure_login_lock_timeout(99);
        assert_eq!(login_lock_timeout(), Duration::from_secs(7), "first login-lock timeout wins");
    }

    #[test]
    fn q08_first_write_wins_in_fresh_process() {
        run_q08_child(&q08_child_name("q08_child_first_write_wins"), "Q08_CHILD_FIRST_WRITE_WINS");
    }

    #[tokio::test]
    async fn q08_child_login_lock_held_refuses() {
        if std::env::var("Q08_CHILD_LOGIN_LOCK_HELD").is_err() {
            return;
        }
        configure_login_lock_timeout(1);
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let slot = BackendSlotId(CkSlotId(0));
        // Wedged holder: another tenant pins the per-slot login lock.
        let held = ctx_mgr.slot_login_lock(slot).lock_owned().await;
        let start = Instant::now();
        let result = acquire_slot_login_lock(&ctx_mgr, slot).await;
        let elapsed = start.elapsed();
        assert_eq!(
            result.unwrap_err(),
            CkRv::GENERAL_ERROR,
            "held login lock must refuse with the documented proxy-serialization RV"
        );
        assert!(
            elapsed >= Duration::from_millis(500),
            "refusal must wait out the configured bound, refused after {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(8),
            "refusal must honor the configured 1s bound, not the 10s default ({elapsed:?})"
        );
        // The refusal is transient: once the holder releases, acquisition
        // succeeds again.
        drop(held);
        assert!(
            acquire_slot_login_lock(&ctx_mgr, slot).await.is_ok(),
            "acquisition must succeed after the holder releases"
        );
    }

    #[test]
    fn q08_login_lock_held_refuses_in_fresh_process() {
        run_q08_child(
            &q08_child_name("q08_child_login_lock_held_refuses"),
            "Q08_CHILD_LOGIN_LOCK_HELD",
        );
    }

    #[tokio::test]
    async fn q08_child_login_lock_free_succeeds() {
        if std::env::var("Q08_CHILD_LOGIN_LOCK_FREE").is_err() {
            return;
        }
        // No configure call: the 10s default must not trip normal
        // (uncontended) login through the real helper.
        let ctx_mgr = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        let slot = BackendSlotId(CkSlotId(0));
        let start = Instant::now();
        let guard = acquire_slot_login_lock(&ctx_mgr, slot).await;
        assert!(guard.is_ok(), "uncontended login-lock acquisition must succeed");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "uncontended acquisition must be immediate"
        );
        drop(guard);
    }

    #[test]
    fn q08_login_lock_free_succeeds_in_fresh_process() {
        run_q08_child(
            &q08_child_name("q08_child_login_lock_free_succeeds"),
            "Q08_CHILD_LOGIN_LOCK_FREE",
        );
    }

    // --- W1-L7-28: per-connection admission under the global breaker ---

    // Final-review F6: the peer admission table is process-global, so the
    // tests that park table entries serialize on this test-only mutex;
    // otherwise a sibling's live entry breaks the size-0 drain assertion
    // in `per_connection_admission_rejects_over_cap`. No production
    // change: the table behavior itself is pinned and green.
    static PEER_ADMISSION_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
        LazyLock::new(|| tokio::sync::Mutex::new(()));

    fn test_peer(octet: u8, port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, octet)),
            port,
        )
    }

    /// Park `n` backend calls holding `peer`'s admission slots. Returns the
    /// join handles plus one releaser per call; each parked call signals
    /// `entered_tx` once its slot is held. All releasers must be fired (or
    /// dropped) or the test binary hangs on teardown.
    async fn park_peer_calls(
        peer: std::net::SocketAddr,
        n: usize,
        entered_tx: tokio::sync::mpsc::Sender<()>,
    ) -> (
        Vec<tokio::task::JoinHandle<Result<CkResult<u8>, Status>>>,
        Vec<std::sync::mpsc::Sender<()>>,
    ) {
        let mut parked = Vec::with_capacity(n);
        let mut releasers = Vec::with_capacity(n);
        for _ in 0..n {
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            releasers.push(release_tx);
            let entered_tx = entered_tx.clone();
            parked.push(tokio::spawn(async move {
                scope_peer_admission(Some(peer), async move {
                    spawn_backend(move || {
                        entered_tx.blocking_send(()).expect("entered signal");
                        release_rx.recv().expect("released");
                        Ok::<u8, CkRv>(7)
                    })
                    .await
                })
                .await
            }));
        }
        (parked, releasers)
    }

    /// W1-L7-28: a peer at its cap is rejected (breaker class) without
    /// running the backend call; released slots admit again and the empty
    /// entry is removed (bounded table).
    #[tokio::test(flavor = "multi_thread")]
    async fn per_connection_admission_rejects_over_cap() {
        let _table_guard = PEER_ADMISSION_TEST_LOCK.lock().await;
        let peer = test_peer(51, 40051);
        let cap = per_connection_max_in_flight();
        assert!(cap >= 1, "per-connection cap must be at least 1");

        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::channel::<()>(cap + 1);
        let (parked, releasers) = park_peer_calls(peer, cap, entered_tx).await;
        for _ in 0..cap {
            entered_rx.recv().await.expect("each parked call holds a slot");
        }

        // Over cap: rejected as HOST_MEMORY (breaker class), backend never runs.
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_clone = Arc::clone(&ran);
        let rejected = scope_peer_admission(Some(peer), async move {
            spawn_backend(move || {
                ran_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<u8, CkRv>(9)
            })
            .await
        })
        .await;
        assert_eq!(
            rejected.expect("admission rejection is a ck_rv, not a transport error"),
            Err(CkRv::HOST_MEMORY),
            "W1-L3-01: per-peer breaker trip surfaces HOST_MEMORY (was DEVICE_ERROR)"
        );
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst), "rejected call must not run");

        // Release everything: slots free and the table entry is removed.
        for tx in releasers {
            tx.send(()).expect("release parked call");
        }
        for handle in parked {
            let result = handle.await.expect("parked task joins").expect("no transport error");
            assert_eq!(result, Ok(7u8));
        }
        assert_eq!(
            peer_admission_table_size_for_test(),
            0,
            "drained peer entries must be removed (bounded table)"
        );

        // The freed cap admits again.
        let again =
            scope_peer_admission(Some(peer), async { spawn_backend(|| Ok::<u8, CkRv>(1)).await })
                .await;
        assert_eq!(again.expect("no transport error"), Ok(1u8));
    }

    /// W1-L7-28: the cap is per peer — an unrelated connection is unaffected
    /// by another peer's exhausted budget.
    #[tokio::test(flavor = "multi_thread")]
    async fn per_connection_admission_is_per_peer() {
        let _table_guard = PEER_ADMISSION_TEST_LOCK.lock().await;
        let busy = test_peer(52, 40052);
        let idle = test_peer(53, 40053);
        let cap = per_connection_max_in_flight();

        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::channel::<()>(cap + 1);
        let (parked, releasers) = park_peer_calls(busy, cap, entered_tx).await;
        for _ in 0..cap {
            entered_rx.recv().await.expect("each parked call holds a slot");
        }

        let other =
            scope_peer_admission(Some(idle), async { spawn_backend(|| Ok::<u8, CkRv>(3)).await })
                .await;
        assert_eq!(other.expect("no transport error"), Ok(3u8), "idle peer must be admitted");

        for tx in releasers {
            tx.send(()).expect("release parked call");
        }
        for handle in parked {
            handle.await.expect("parked task joins").expect("no transport error").unwrap();
        }
    }

    /// W1-L7-28 characterization: without a scoped peer (UDS / unknown
    /// transport) backend calls run unadmitted, as before.
    #[tokio::test]
    async fn per_connection_admission_skipped_without_peer() {
        let result = spawn_backend(|| Ok::<u8, CkRv>(5)).await;
        assert_eq!(result.expect("no transport error"), Ok(5u8));
    }

    /// W1-L7-02: a context with a bound transport identity keeps that
    /// identity as its quota key even when a peer is published —
    /// authenticated quotas are unchanged.
    #[tokio::test]
    async fn principal_quota_key_prefers_bound_identity_over_peer() {
        let ctx_mgr = ContextManager::new(Duration::from_secs(300), 0);
        let ctx_id = ctx_mgr.create_context(Some("alice".to_string())).await.unwrap();
        let peer = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            4321,
        );
        let key =
            scope_peer_admission(Some(peer), async { principal_quota_key(&ctx_mgr, &ctx_id) })
                .await;
        assert_eq!(key, "alice", "bound identity must win over the peer key");
    }

    /// W1-L7-02: unauthenticated contexts (no bound identity) share one
    /// quota key per peer IP, so N contexts cannot multiply the caps.
    /// The key is IP-only: ports never split a peer's quota.
    #[tokio::test]
    async fn principal_quota_key_uses_peer_ip_for_unauthenticated() {
        let ctx_mgr = ContextManager::new(Duration::from_secs(300), 0);
        let ctx_a = ctx_mgr.create_context(None).await.unwrap();
        let ctx_b = ctx_mgr.create_context(None).await.unwrap();
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));
        let key_a = scope_peer_admission(Some(std::net::SocketAddr::new(ip, 1111)), async {
            principal_quota_key(&ctx_mgr, &ctx_a)
        })
        .await;
        let key_b = scope_peer_admission(Some(std::net::SocketAddr::new(ip, 2222)), async {
            principal_quota_key(&ctx_mgr, &ctx_b)
        })
        .await;
        assert_eq!(key_a, "192.0.2.7", "unauthenticated key must be the peer IP");
        assert_eq!(key_b, key_a, "same-IP contexts must share one quota key");
        let other_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 8));
        let key_c = scope_peer_admission(Some(std::net::SocketAddr::new(other_ip, 1111)), async {
            principal_quota_key(&ctx_mgr, &ctx_b)
        })
        .await;
        assert_ne!(key_c, key_a, "different peer IPs must not share a quota key");
    }

    /// W1-L7-02 characterization: without a published peer (UDS /
    /// unknown transport) the unauthenticated key stays the context id,
    /// as before — there is no IP to key on.
    #[tokio::test]
    async fn principal_quota_key_falls_back_to_ctx_id_without_peer() {
        let ctx_mgr = ContextManager::new(Duration::from_secs(300), 0);
        let ctx_id = ctx_mgr.create_context(None).await.unwrap();
        assert!(current_peer().is_none(), "setup: no peer must be published");
        assert_eq!(
            principal_quota_key(&ctx_mgr, &ctx_id),
            ctx_id.0,
            "peerless contexts keep the context-id key"
        );
    }

    /// Q16 box 2: the timeout shape (worker still out when the error arm
    /// runs) stays armed, and the detached settler closes a late `Ok`
    /// exactly once. The sender is held without reporting to model a
    /// worker that has not returned; no 30s timeout is awaited.
    #[tokio::test]
    async fn open_completion_owner_timeout_shape_settles_late_success() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();

        let (tx, mut owner) = OpenSessionCompletionOwner::arm(&backend);
        // Worker still out: no report yet. The error arm must stay armed.
        owner.settle_on_error();
        assert!(owner.completion.is_some(), "pending worker must stay armed");
        drop(owner);

        // The worker now completes with a real session; the settler owns it.
        let late = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        assert_eq!(mock.open_session_count(), 1);
        tx.send(Ok(late)).expect("settler awaiting");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if mock.open_session_count() == 0 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "settler must close the late session");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mock.close_session_call_count(), 1, "exactly one settlement close");
    }

    /// Q16 box 2: timeout racing completion — the worker reported a
    /// real success before the error arm ran (`try_recv` consumes the
    /// only copy). The owner must settle the known handle itself, not
    /// stay armed on a consumed channel.
    #[tokio::test]
    async fn open_completion_owner_timeout_race_settles_known_success() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();

        let late = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let (tx, mut owner) = OpenSessionCompletionOwner::arm(&backend);
        tx.send(Ok(late)).expect("owner awaiting");
        owner.settle_on_error();
        assert!(owner.completion.is_none(), "consumed copy must disarm");
        drop(owner);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if mock.open_session_count() == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "race settlement must close the known session"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mock.close_session_call_count(), 1, "exactly one settlement close");
    }

    /// Q16 box 2: a reported genuine error disarms (no task, no close),
    /// and a late error through an armed owner settles nothing.
    #[tokio::test]
    async fn open_completion_owner_error_paths_settle_nothing() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();

        // Genuine backend error: copy present, disarms synchronously.
        let (tx, mut owner) = OpenSessionCompletionOwner::arm(&backend);
        tx.send(Err(CkRv::SESSION_COUNT)).expect("owner awaiting");
        owner.settle_on_error();
        assert!(owner.completion.is_none(), "genuine error must disarm");
        drop(owner);
        assert_eq!(mock.close_session_call_count(), 0, "no settlement close on error");

        // Late backend error through an armed owner: settler no-ops.
        // The send notifies the settler; yield so its ready `rx` polls
        // before asserting no close was issued.
        let (tx, owner) = OpenSessionCompletionOwner::arm(&backend);
        drop(owner);
        tx.send(Err(CkRv::DEVICE_ERROR)).expect("settler awaiting");
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            mock.close_session_call_count(),
            0,
            "a late error owns no handle and must issue no close"
        );
    }

    /// Q16 box 2 (fix round 2): a normally consumed `Ok` disarms — the
    /// register/fallback settlement owns the handle and the owner must
    /// issue NO settlement close. The worker's success copy is queued
    /// through the REAL channel before disarming (mirroring production,
    /// where the send strictly precedes the primary return), so a disarm
    /// that wrongly transferred the receiver to settlement would observe
    /// `Ok(live)` and close the consumed handle. Proves BOTH: (a) the
    /// consumed handle remains live and usable (a follow-up use succeeds
    /// and an explicit close of it succeeds), and (b) the settlement path
    /// was provably not taken — zero close calls AND the handle still
    /// natively present, after a settle window in which a wrongly armed
    /// settler would have fired.
    #[tokio::test]
    async fn open_completion_owner_consumed_success_disarms_without_settlement_close() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();

        let live = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let (tx, mut owner) = OpenSessionCompletionOwner::arm(&backend);
        // Queue the success copy through the real channel BEFORE
        // disarming. An empty channel would let a transfer-to-settlement
        // disarm bug pass vacuously (nothing to close).
        tx.send(Ok(live)).expect("owner awaiting");
        // The consumed-`Ok` arm: ownership transfers to register/fallback.
        owner.disarm();
        assert!(owner.completion.is_none(), "consumed success must disarm");
        drop(owner);
        // Settle window: yields plus a sleep, so a wrongly spawned
        // settler would have polled AND its detached close would have
        // landed before the assertions below. (Sufficiency is proven by
        // the RED probe: the deliberately broken disarm fails here.)
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        // (b) Settlement provably not taken: zero close calls ...
        assert_eq!(
            mock.close_session_call_count(),
            0,
            "disarmed owner must issue no settlement close"
        );
        // ... AND the consumed handle still natively present (any
        // settlement close of `live` would have removed it) ...
        assert_eq!(
            mock.open_session_count(),
            1,
            "no settlement may have touched the consumed handle"
        );
        // (a) ... AND the consumed handle remains usable: a follow-up
        // use succeeds, then an explicit close of it succeeds.
        mock.get_session_info(live).expect("consumed handle remains usable");
        mock.close_session(live).expect("consumed handle remains usable");
        assert_eq!(mock.open_session_count(), 0);
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(mock.close_session_call_count(), 1, "only the explicit close ran");
    }

    /// P2-13: the object instantiation of the same owner — timeout
    /// shape (worker still out) stays armed, and the detached settler
    /// destroys every late-minted object exactly once.
    #[tokio::test]
    async fn object_mint_owner_timeout_shape_destroys_late_objects() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();

        let (tx, mut owner) = ObjectMintCompletionOwner::arm(&backend);
        owner.settle_on_error();
        assert!(owner.completion.is_some(), "pending worker must stay armed");
        drop(owner);

        // Handler shape: capture begun before the mints, so the
        // payload carries their lifetimes (an uncaptured payload
        // against this tracking backend must refuse, by design).
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let first = mock.create_object(session, Some(&[])).unwrap();
        let second = mock.create_object(session, Some(&[])).unwrap();
        let captured = capture.captured();
        drop(capture);
        assert_eq!(mock.live_object_count(), 2);
        // Zero handles and duplicates in the extraction are inert.
        tx.send(Ok(LateMintedObjects::from_captured(
            session,
            [first, CkObjectHandle(0), second, first],
            &captured,
        )))
        .expect("settler awaiting");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if mock.live_object_count() == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "settler must destroy the late objects"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mock.destroy_call_count(), 2, "each late object destroyed exactly once");
    }

    /// P2-13: object instantiation — a reported genuine error disarms
    /// and a disarmed (consumed) success issues no destroy.
    #[tokio::test]
    async fn object_mint_owner_error_and_consumed_paths_destroy_nothing() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();

        // Genuine backend error: copy present, disarms synchronously.
        let (tx, mut owner) = ObjectMintCompletionOwner::arm(&backend);
        tx.send(Err(CkRv::DEVICE_MEMORY)).expect("owner awaiting");
        owner.settle_on_error();
        assert!(owner.completion.is_none(), "genuine error must disarm");
        drop(owner);

        // Consumed success: queue the copy, then disarm — no destroy.
        let live = mock.create_object(session, Some(&[])).unwrap();
        let (tx, mut owner) = ObjectMintCompletionOwner::arm(&backend);
        tx.send(Ok(LateMintedObjects::single(session, live))).expect("owner awaiting");
        owner.disarm();
        assert!(owner.completion.is_none(), "consumed success must disarm");
        drop(owner);
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(mock.destroy_call_count(), 0, "no settlement destroy on error/consumed paths");
        assert_eq!(mock.live_object_count(), 1, "consumed object must survive");
    }

    /// P2-13 incarnation regression: a timed-out mint under the first
    /// session incarnation settles after that session closed and the
    /// provider recycled both numeric handles (mock recycling reuses
    /// session 7 / object 9 shapes — here the first handles). The
    /// detached destroy is bound to the captured incarnation, so the
    /// replacement object on the replacement session must survive
    /// and no destroy may reach the backend.
    #[tokio::test]
    async fn object_mint_owner_recycled_handles_replacement_survives() {
        use pkcs11_proxy_ng_backend::MockBackend;
        use pkcs11_proxy_ng_backend::Pkcs11Backend as _;

        let mock = Arc::new(MockBackend::default_test());
        mock.set_handle_recycling(true);
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let incarnation_a = backend.session_incarnation(session).expect("open session bound");

        // Timed-out mint: arm (capturing incarnation A), mint the late
        // object, then stay armed through the error arm and Drop.
        let (tx, mut owner) =
            ObjectMintCompletionOwner::arm_for_session(&no_clients(), &backend, session);
        let minted = mock.create_object(session, Some(&[])).unwrap();
        owner.settle_on_error();
        assert!(owner.completion.is_some(), "pending worker must stay armed");
        drop(owner);

        // The original session closes (its session objects die with
        // it) and the provider recycles both numeric handles.
        mock.close_session(session).unwrap();
        assert_eq!(backend.session_incarnation(session), None, "close invalidates incarnation");
        let reopened = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        assert_eq!(reopened, session, "recycling mock must reuse the session handle");
        let incarnation_b = backend.session_incarnation(reopened).expect("reopened bound");
        assert_ne!(incarnation_a, incarnation_b, "reopened session gets a fresh incarnation");
        let replacement = mock.create_object(reopened, Some(&[])).unwrap();
        assert_eq!(replacement, minted, "recycling mock must reuse the object handle");
        assert_eq!(mock.live_object_count(), 1);

        // The late mint result now arrives at the detached settler.
        tx.send(Ok(LateMintedObjects::single(session, minted))).expect("settler awaiting");
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            mock.destroy_call_count(),
            0,
            "stale-incarnation destroy must not reach backend"
        );
        assert_eq!(mock.live_object_count(), 1, "replacement object must survive settlement");
        mock.get_object_size(reopened, replacement).expect("replacement remains usable");
    }

    /// P2-13 positive control: settlement under the same live
    /// incarnation still destroys the late-minted object.
    #[tokio::test]
    async fn object_mint_owner_same_incarnation_settle_still_destroys() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.set_handle_recycling(true);
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();

        let (tx, mut owner) =
            ObjectMintCompletionOwner::arm_for_session(&no_clients(), &backend, session);
        // Handler shape: capture begun before the mint.
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let minted = mock.create_object(session, Some(&[])).unwrap();
        let captured = capture.captured();
        drop(capture);
        owner.settle_on_error();
        assert!(owner.completion.is_some(), "pending worker must stay armed");
        drop(owner);
        tx.send(Ok(LateMintedObjects::from_captured(session, [minted], &captured)))
            .expect("settler awaiting");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if mock.live_object_count() == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "same-incarnation settler must destroy the late object"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mock.destroy_call_count(), 1, "same-incarnation settle destroys exactly once");
    }

    /// Object-lifetime regression: a timed-out mint whose payload was
    /// bound at mint time settles after the client destroyed the
    /// original and a new mint reused the numeric handle in the SAME
    /// live session. The stale settlement must refuse on lifetime and
    /// issue no destroy, so the valid replacement survives.
    #[tokio::test]
    async fn object_mint_owner_same_session_recycled_handle_replacement_survives() {
        use pkcs11_proxy_ng_backend::MockBackend;
        use pkcs11_proxy_ng_backend::Pkcs11Backend as _;

        let mock = Arc::new(MockBackend::default_test());
        mock.set_handle_recycling(true);
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();

        let (tx, mut owner) =
            ObjectMintCompletionOwner::arm_for_session(&no_clients(), &backend, session);
        // Handler shape: capture begun BEFORE the mint, so the
        // payload binds the mint's own lifetime atomically.
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let minted = mock.create_object(session, Some(&[])).unwrap();
        let captured = capture.captured();
        drop(capture);
        let payload = LateMintedObjects::from_captured(session, [minted], &captured);
        owner.settle_on_error();
        assert!(owner.completion.is_some(), "pending worker must stay armed");
        drop(owner);

        // The client destroys the original; a new mint reuses the
        // numeric handle in the same live session.
        mock.destroy_object(session, minted).unwrap();
        assert_eq!(mock.live_object_count(), 0);
        let replacement = mock.create_object(session, Some(&[])).unwrap();
        assert_eq!(replacement, minted, "recycling mock must reuse the object handle");
        assert_eq!(mock.destroy_call_count(), 1, "only the explicit destroy so far");

        tx.send(Ok(payload)).expect("settler awaiting");
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            mock.destroy_call_count(),
            1,
            "stale-lifetime settlement must issue no extra destroy"
        );
        assert_eq!(mock.live_object_count(), 1, "replacement object must survive settlement");
        mock.get_object_size(session, replacement).expect("replacement remains usable");
    }

    /// Atomic capture (payload level): lifetimes captured at mint
    /// time (capture begun before the mint, as the handlers do) still
    /// name the ORIGINAL object after a destroy+recreate in the same
    /// session, so settlement refuses and the replacement survives.
    #[test]
    fn captured_payload_settle_after_same_session_replacement_survives() {
        use pkcs11_proxy_ng_backend::MockBackend;
        use pkcs11_proxy_ng_backend::Pkcs11Backend as _;

        let mock = MockBackend::default_test();
        mock.set_handle_recycling(true);
        mock.initialize().unwrap();
        let backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend = &mock;
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();

        // Handler shape: capture begins BEFORE the backend mint call
        // on the minting thread; the payload is built from the pairs.
        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let minted = mock.create_object(session, Some(&[])).unwrap();
        let captured = capture.captured();
        drop(capture);
        let payload = LateMintedObjects::from_captured(session, [minted], &captured);

        mock.destroy_object(session, minted).unwrap();
        let replacement = mock.create_object(session, Some(&[])).unwrap();
        assert_eq!(replacement, minted, "recycling mock must reuse the object handle");
        assert_eq!(mock.destroy_call_count(), 1, "only the explicit destroy so far");

        assert_eq!(payload.settle(backend), Err(CkRv::OBJECT_HANDLE_INVALID));
        assert_eq!(mock.destroy_call_count(), 1, "settlement must issue no destroy");
        assert_eq!(mock.live_object_count(), 1, "replacement must survive settlement");
        mock.get_object_size(session, replacement).expect("replacement remains usable");
    }

    /// Missed capture (payload level): a payload carrying NO captured
    /// lifetime settling against the tracking mock after replacement
    /// must refuse — never a blind raw-handle destroy.
    #[test]
    fn uncaptured_payload_settle_after_replacement_survives() {
        use pkcs11_proxy_ng_backend::MockBackend;
        use pkcs11_proxy_ng_backend::Pkcs11Backend as _;

        let mock = MockBackend::default_test();
        mock.set_handle_recycling(true);
        mock.initialize().unwrap();
        let backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend = &mock;
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();

        let minted = mock.create_object(session, Some(&[])).unwrap();
        mock.destroy_object(session, minted).unwrap();
        let replacement = mock.create_object(session, Some(&[])).unwrap();
        assert_eq!(replacement, minted);
        let destroys_before = mock.destroy_call_count();

        let payload = LateMintedObjects::single(session, replacement);
        assert_eq!(payload.settle(backend), Err(CkRv::OBJECT_HANDLE_INVALID));
        assert_eq!(mock.destroy_call_count(), destroys_before, "no destroy may be issued");
        assert_eq!(mock.live_object_count(), 1, "replacement must survive");
        mock.get_object_size(session, replacement).expect("replacement remains usable");
    }

    /// Cross-session destroy (payload level): the origin session's
    /// captured settlement must not destroy a replacement minted
    /// under the destroying session.
    #[test]
    fn captured_payload_cross_session_destroy_settle_survives() {
        use pkcs11_proxy_ng_backend::MockBackend;
        use pkcs11_proxy_ng_backend::Pkcs11Backend as _;

        let mock = MockBackend::default_test();
        mock.set_handle_recycling(true);
        mock.initialize().unwrap();
        let backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend = &mock;
        let origin = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let other = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();
        let token_template = [CkAttribute {
            attr_type: CkAttributeType::TOKEN,
            value: Some(CkAttributeValue::Bool(true)),
        }];

        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(origin);
        let minted = mock.create_object(origin, Some(&token_template)).unwrap();
        let captured = capture.captured();
        drop(capture);
        let mut payload = LateMintedObjects::from_captured(origin, [minted], &captured);
        payload.bind_incarnation(backend.session_incarnation(origin));

        mock.set_find_objects_result(vec![minted]);
        mock.find_objects_init(other, Some(&[])).unwrap();
        assert_eq!(mock.find_objects(other, 10).unwrap(), vec![minted]);
        mock.find_objects_final(other).unwrap();
        mock.destroy_object(other, minted).unwrap();
        let replacement = mock.create_object(other, Some(&token_template)).unwrap();
        assert_eq!(replacement, minted);
        let destroys_before = mock.destroy_call_count();

        assert_eq!(payload.settle(backend), Err(CkRv::OBJECT_HANDLE_INVALID));
        assert_eq!(mock.destroy_call_count(), destroys_before, "no destroy may be issued");
        assert_eq!(mock.live_object_count(), 1, "replacement must survive");
        mock.get_object_size(other, replacement).expect("replacement remains usable");
    }

    /// Positive control (payload level): an undisturbed captured
    /// mint settles exactly once.
    #[test]
    fn captured_payload_undisturbed_settles_exactly_once() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = MockBackend::default_test();
        mock.initialize().unwrap();
        let backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend = &mock;
        let session = mock.open_session(CkSlotId(0), CkSessionFlags::SERIAL_SESSION).unwrap();

        let capture = pkcs11_proxy_ng_backend::mint_capture::begin(session);
        let minted = mock.create_object(session, Some(&[])).unwrap();
        let captured = capture.captured();
        drop(capture);
        let payload = LateMintedObjects::from_captured(session, [minted], &captured);

        payload.settle(backend).expect("undisturbed captured mint must settle");
        assert_eq!(mock.live_object_count(), 0);
        assert_eq!(mock.destroy_call_count(), 1, "settled exactly once");
    }

    /// Q16 box 2 (fix round 1): a sender dropped without reporting
    /// (breaker refusal, worker panic — the backend produced no outcome)
    /// issues NO compensating close, on either the error arm or the
    /// armed-`Drop` arm.
    #[tokio::test]
    async fn open_completion_owner_closed_sender_settles_nothing() {
        use pkcs11_proxy_ng_backend::MockBackend;

        let mock = Arc::new(MockBackend::default_test());
        mock.initialize().unwrap();
        let backend: Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend> = mock.clone();

        // Error arm: a dropped sender disarms synchronously.
        let (tx, mut owner) = OpenSessionCompletionOwner::arm(&backend);
        drop(tx);
        owner.settle_on_error();
        assert!(owner.completion.is_none(), "dropped sender must disarm the error arm");
        drop(owner);
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            mock.close_session_call_count(),
            0,
            "refusal/panic error arm must issue no close"
        );

        // Armed-`Drop` arm: the settler observes the closed channel and
        // no-ops — the outcome is unknown, so no blind close runs.
        let (tx, owner) = OpenSessionCompletionOwner::arm(&backend);
        drop(tx);
        drop(owner);
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            mock.close_session_call_count(),
            0,
            "closed-sender Drop arm must issue no close"
        );
    }
}
