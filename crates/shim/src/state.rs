use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::Duration;

use cryptoki_sys::{CK_SESSION_HANDLE, CK_SLOT_ID};
use pkcs11_proxy_ng_client::{ConnectTimeouts, Pkcs11Client};
use pkcs11_proxy_ng_proto::convert::message_params::MessageParameterShape;
use pkcs11_proxy_ng_types::{CkRv, MechanismRegistry};

use crate::per_process::PerProcess;

/// The shim's tokio runtime. Its only operation is [`ShimRuntime::block_on`],
/// so no socket I/O can run without the SIGPIPE protection.
pub struct ShimRuntime(tokio::runtime::Runtime);

impl ShimRuntime {
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        // Apple systems need no guard: tokio's sockets have SO_NOSIGPIPE there.
        #[cfg(all(unix, not(target_vendor = "apple")))]
        let _guard = crate::sigpipe::SigpipeGuard::new();
        self.0.block_on(future)
    }
}

/// Fork-aware tokio runtime cell (T2run: macOS run-6). A `OnceLock`
/// runtime is inherited across `fork()` with a dead I/O driver (the
/// kqueue fd does not survive; the first post-fork `block_on` panics
/// with EBADF and aborts the child). The pid tag detects the fork: a
/// process whose pid differs from the tag leaks a fresh runtime and
/// claims the cell. Leaked runtimes are never dropped, so no
/// destructor ever touches a dead driver.
///
/// Lock-free by design: a mutex here could be inherited
/// locked-by-a-dead-thread after a fork inside a build. Races are
/// benign — every racer builds a valid runtime for the current pid
/// and uses its own; the losers' runtimes leak but stay valid.
static RUNTIME_PTR: AtomicPtr<ShimRuntime> = AtomicPtr::new(std::ptr::null_mut());
/// Pid the current `RUNTIME_PTR` was built for (0 = unbuilt).
static RUNTIME_PID: AtomicU32 = AtomicU32::new(0);
/// Pid whose lifecycle flags (`INITIALIZED`, `CLIENT_RECONNECT_REQUIRED`)
/// are live (0 = unclaimed). Claimed by [`reclaim_after_fork`].
static SHIM_PID: AtomicU32 = AtomicU32::new(0);
static CLIENT: PerProcess<OnceLock<tokio::sync::Mutex<Pkcs11Client>>> = PerProcess::new();
/// Guards the one-time CLIENT initialization so that concurrent callers
/// wait rather than racing to connect, and so that a failed init is
/// retried on the next `C_Initialize` rather than being cached forever.
/// Held while connecting, which can take many seconds: [`PerProcess`] keeps a
/// child that is forked meanwhile from waiting for it forever.
static CLIENT_INIT: PerProcess<Mutex<()>> = PerProcess::new();
/// `C_Finalize` ends the PKCS#11 application context.  A later
/// `C_Initialize` must re-read connection configuration instead of reusing a
/// channel that may point at an old daemon.
static CLIENT_RECONNECT_REQUIRED: AtomicBool = AtomicBool::new(false);

/// Cached pre-init failed-dial outcome (W1-C7-01). A pre-init probe against
/// an unreachable daemon burns one full dial series (~21 s at the default
/// 10 attempts + backoff); without a cache, every `C_GetFunctionList` /
/// `C_GetInterfaceList` / `C_GetInterface` call re-pays it. The key folds
/// the pid and endpoint together so a forked child and an endpoint change
/// both miss the cache and dial fresh — lock-free on purpose, so no
/// fork-inherited mutex is ever touched on this path.
static PRE_INIT_CONNECT_FAILED: AtomicBool = AtomicBool::new(false);
static PRE_INIT_CONNECT_FAILED_KEY: AtomicU64 = AtomicU64::new(0);

/// Dial-series counter, test-only: each `connect_with_retry` invocation is
/// one series of up to `MAX_ATTEMPTS` attempts.
#[cfg(test)]
static CONNECT_SERIES: AtomicU32 = AtomicU32::new(0);

#[cfg(test)]
pub(crate) fn connect_series_count() -> u32 {
    CONNECT_SERIES.load(Ordering::Relaxed)
}

fn pre_init_failure_key(endpoint: &str) -> u64 {
    // FNV-1a over the pid + endpoint; compared only within this process.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in std::process::id().to_le_bytes().iter().chain(endpoint.as_bytes()) {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Whether the pre-init dial to the current endpoint already failed.
/// Consulted only while `!is_initialized()`; `C_Initialize` sets the
/// initialized flag before connecting, so it always dials fresh.
pub(crate) fn pre_init_connect_failed() -> bool {
    if !PRE_INIT_CONNECT_FAILED.load(Ordering::Acquire) {
        return false;
    }
    // W1-L8-02: an unresolvable endpoint (e.g. tls:// socket) has no
    // cache key; report "no cached failure" so the probe reaches the
    // connect path, which surfaces the loud parse error.
    let Ok(endpoint) = resolve_endpoint_from_env() else {
        return false;
    };
    PRE_INIT_CONNECT_FAILED_KEY.load(Ordering::Relaxed) == pre_init_failure_key(&endpoint)
}

fn record_pre_init_connect_failure(endpoint: &str) {
    PRE_INIT_CONNECT_FAILED_KEY.store(pre_init_failure_key(endpoint), Ordering::Relaxed);
    PRE_INIT_CONNECT_FAILED.store(true, Ordering::Release);
}

/// Drop any cached pre-init dial failure. Called on successful connect,
/// reconnect-required, re-probe/cache-clear, and by tests for isolation.
pub(crate) fn clear_pre_init_connect_failure() {
    PRE_INIT_CONNECT_FAILED.store(false, Ordering::Release);
}

/// The mechanism registry uses a two-level wrapper:
///
/// * `OnceLock<...>` so the very first registry can be installed exactly
///   once during `C_Initialize`, matching the historical contract.
/// * `RwLock<Arc<MechanismRegistry>>` so subsequent probes
///   (`reprobe()`-driven) can atomically swap the registry without
///   blocking concurrent readers — readers clone the `Arc` while holding
///   the read lock for only a couple of nanoseconds, then drop the lock
///   before doing any work.
///
/// Readers MUST NOT hold the read guard across FFI or RPC calls; that
/// invariant is enforced by the fact that the public accessor returns
/// an owned `Arc<MechanismRegistry>` rather than a borrow tied to the
/// guard.
static MECHANISM_REGISTRY: OnceLock<RwLock<Arc<MechanismRegistry>>> = OnceLock::new();

/// Lock a process-global session/message map, recovering from poison
/// (T07, C-B2) instead of panicking or silently skipping the operation.
///
/// Soundness: every critical section on these maps performs only
/// `HashMap` insert/remove/clear/retain/`entry().or_insert_with()`
/// with an allocation-only closure, plus `Arc` clones. None of those
/// can mutate-then-panic: `or_insert_with` inserts only after its
/// closure returns, and `HashMap` itself panics solely on capacity
/// overflow (requires `isize::MAX` entries — unreachable) or
/// allocation failure (abort-class, never unwound through here). A
/// poisoned guard therefore always dereferences to a structurally
/// valid map holding whole committed entries, so recovering with
/// `into_inner` and completing the operation is exact: reads see
/// committed state, writes/evictions/clears take effect, and no orphan
/// entry is ever retained behind a skipped op. The poison flag itself
/// is deliberately NOT cleared — every later accessor re-recovers
/// through this same helper rather than one blind `clear_poison` that
/// would suppress the error for all future users.
pub(crate) fn lock_recovering<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Take the registry `RwLock` for reading, recovering from poison
/// (T07, C-B2). Sound for the same whole-`Arc` reason documented on
/// [`try_mechanism_registry`]: any value behind the lock is a complete
/// registry snapshot.
pub(crate) fn read_registry_recovering(
    lock: &RwLock<Arc<MechanismRegistry>>,
) -> std::sync::RwLockReadGuard<'_, Arc<MechanismRegistry>> {
    lock.read().unwrap_or_else(|poison| poison.into_inner())
}

/// Take the registry `RwLock` for writing, recovering from poison
/// (T07, C-B2). The recovered guard is immediately overwritten with a
/// fresh `Arc`, so whatever a panicked writer left behind is dropped
/// whole — no torn state can survive the assignment.
pub(crate) fn write_registry_recovering(
    lock: &RwLock<Arc<MechanismRegistry>>,
) -> std::sync::RwLockWriteGuard<'_, Arc<MechanismRegistry>> {
    lock.write().unwrap_or_else(|poison| poison.into_inner())
}

/// Fallible read of the current mechanism registry (T07, C-B2).
///
/// * No registry installed yet — pre-init, or a data-plane call racing
///   `C_Initialize` between the init-flag claim and the seed install —
///   maps to `CRYPTOKI_NOT_INITIALIZED`, never a panic.
/// * A poisoned `RwLock` recovers via `into_inner`. Replacement
///   preserves the readers' snapshot invariant: [`replace_mechanism_registry`]
///   publishes under the write lock with a single whole-`Arc`
///   assignment, readers clone under the read lock, and no critical
///   section can leave a partial registry behind (the only panics
///   possible there are abort-class allocation failures). A reader
///   that clones the recovered `Arc` therefore holds either the
///   pre-swap or the post-swap registry — never a torn hybrid — and
///   in-flight operations keep working on the snapshot they cloned.
///
/// Callers do not have to worry about locking — the
/// `Arc<MechanismRegistry>` is captured and the underlying lock is
/// released before this function returns.
pub fn try_mechanism_registry() -> Result<Arc<MechanismRegistry>, CkRv> {
    let lock = MECHANISM_REGISTRY.get().ok_or(CkRv::CRYPTOKI_NOT_INITIALIZED)?;
    Ok(read_registry_recovering(lock).clone())
}

/// Returns a cheap clone of the current mechanism registry.
///
/// Panics if called before [`replace_mechanism_registry`] has installed
/// the first registry — production call sites that can run pre-init or
/// race `C_Initialize` must use [`try_mechanism_registry`] instead. A
/// poisoned lock recovers (same invariant as `try_mechanism_registry`);
/// only the never-installed case panics, and only in test/controlled
/// contexts that install first.
pub fn mechanism_registry() -> Arc<MechanismRegistry> {
    try_mechanism_registry().expect("MechanismRegistry not initialized")
}

/// Install or atomically replace the global mechanism registry.
///
/// First invocation (from `C_Initialize`) creates the `RwLock` inside
/// the `OnceLock`; later invocations (from `reprobe()`) acquire the
/// write lock and swap the `Arc` in-place. Existing readers that already
/// cloned the `Arc` keep using the old registry until they drop it,
/// which preserves consistency for in-flight operations. A poisoned
/// write lock recovers and is overwritten with the fresh `Arc` (see
/// `write_registry_recovering`).
pub fn replace_mechanism_registry(reg: MechanismRegistry) {
    let arc = Arc::new(reg);
    match MECHANISM_REGISTRY.get() {
        Some(lock) => {
            *write_registry_recovering(lock) = arc;
        }
        None => {
            // Ignore the race outcome: if another thread already
            // installed the OnceLock between our `get()` and `set()`,
            // we fall through to a swap on the next call.
            let _ = MECHANISM_REGISTRY.set(RwLock::new(arc));
        }
    }
}

/// Whether `C_Initialize` has been called and returned `CKR_OK`.
///
/// The shim checks this flag locally before forwarding to the server so
/// that `CKR_CRYPTOKI_ALREADY_INITIALIZED` (double init) and
/// `CKR_CRYPTOKI_NOT_INITIALIZED` (finalize before init) are returned
/// without a network round-trip.
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Claim `slot` for `pid`, retrying `compare_exchange_weak` until the claim
/// lands or another claimant's pid is observed.
///
/// Returns `true` exactly when this call performed the claim (i.e. the
/// caller owns the reset). A single weak CAS can fail spuriously (W1-C6-05),
/// which previously skipped the child's lifecycle reset for that call; the
/// loop retries on any observed value other than `pid`, so a spurious
/// failure can no longer drop the reset.
fn claim_pid_slot(slot: &AtomicU32, pid: u32) -> bool {
    let mut current = slot.load(Ordering::Relaxed);
    loop {
        if current == pid {
            return false;
        }
        match slot.compare_exchange_weak(current, pid, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

/// Reset fork-unsafe lifecycle flags when the process forked since the
/// shim state was claimed. After this, the child's `C_Initialize` runs
/// the full path (fresh runtime via [`runtime`], new connection) instead of
/// inheriting the parent's dead I/O driver and sockets. No-op fast path:
/// one atomic load when the pid already matches.
///
/// The connection, the session maps and the locks held during a call to the
/// daemon are [`PerProcess`], so the child starts without them. It does inherit
/// the interface tables and the mechanism registry. Their locks, and the
/// `OnceLock`s, are held only for work in memory, never during I/O. A fork in
/// that very moment can still block the child. Only a
/// `pthread_atfork` handler could rule that out, and it would make every
/// `fork()` of the application wait for the shim.
fn reclaim_after_fork() {
    let pid = std::process::id();
    if claim_pid_slot(&SHIM_PID, pid) {
        INITIALIZED.store(false, Ordering::Release);
        CLIENT_RECONNECT_REQUIRED.store(true, Ordering::Release);
    }
}

/// Returns `true` if `C_Initialize` has completed successfully.
pub fn is_initialized() -> bool {
    reclaim_after_fork();
    INITIALIZED.load(Ordering::Acquire)
}

/// Transition from uninitialized → initialized.
/// Returns `true` if the transition succeeded (i.e., was not already set).
pub fn mark_initialized() -> bool {
    reclaim_after_fork();
    INITIALIZED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

/// Transition from initialized → uninitialized.
pub fn mark_finalized() {
    INITIALIZED.store(false, Ordering::Release);
}

/// Require the next client access to connect from the current environment.
pub fn mark_client_reconnect_required() {
    CLIENT_RECONNECT_REQUIRED.store(true, Ordering::Release);
    // A forced reconnect must dial fresh — never reuse a cached failure.
    clear_pre_init_connect_failure();
}

pub type SessionSlotMap = Mutex<HashMap<CK_SESSION_HANDLE, CK_SLOT_ID>>;

static SESSION_SLOTS: PerProcess<SessionSlotMap> = PerProcess::new();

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

type MessageOperationStateMap =
    Mutex<HashMap<(CK_SESSION_HANDLE, MessageOperation), Arc<Mutex<MessageOperationState>>>>;
static MESSAGE_OPERATION_STATES: PerProcess<MessageOperationStateMap> = PerProcess::new();

/// Return the stable per-session/per-operation guard object without retaining
/// the global map lock. Callers lock this object across parsing, RPC and
/// writeback so a concurrent Init cannot change shape mid-call.
pub(crate) fn message_operation_state(
    h_session: CK_SESSION_HANDLE,
    operation: MessageOperation,
) -> Arc<Mutex<MessageOperationState>> {
    lock_recovering(&MESSAGE_OPERATION_STATES)
        .entry((h_session, operation))
        .or_insert_with(|| Arc::new(Mutex::new(MessageOperationState::default())))
        .clone()
}

fn evict_message_operations(h_session: CK_SESSION_HANDLE) {
    lock_recovering(&MESSAGE_OPERATION_STATES).retain(|(session, _), _| *session != h_session);
}

/// Sessions whose last successful `C_SignInit` was for a one-time password
/// mechanism. Their signature has offsets where the application expects
/// pointers.
static ONE_TIME_PASSWORD_SESSIONS: PerProcess<Mutex<HashSet<CK_SESSION_HANDLE>>> =
    PerProcess::new();

pub(crate) fn set_signs_one_time_password(h_session: CK_SESSION_HANDLE, yes: bool) {
    let mut sessions = lock_recovering(&ONE_TIME_PASSWORD_SESSIONS);
    if yes {
        sessions.insert(h_session);
    } else {
        sessions.remove(&h_session);
    }
}

pub(crate) fn signs_one_time_password(h_session: CK_SESSION_HANDLE) -> bool {
    lock_recovering(&ONE_TIME_PASSWORD_SESSIONS).contains(&h_session)
}

/// The output buffer of a call that answered `CKR_PENDING`: its address and
/// size. The application keeps it alive until the call is completed, as for a
/// provider. `C_AsyncComplete` puts the result there.
type AsyncOutputs = Mutex<HashMap<(CK_SESSION_HANDLE, &'static str), (usize, usize)>>;
static ASYNC_OUTPUTS: PerProcess<AsyncOutputs> = PerProcess::new();

pub(crate) fn remember_async_output(
    h_session: CK_SESSION_HANDLE,
    function: &'static str,
    output: *mut u8,
    capacity: usize,
) {
    let buffer = (output.expose_provenance(), capacity);
    lock_recovering(&ASYNC_OUTPUTS).insert((h_session, function), buffer);
}

/// Take the buffer: a completed call no longer uses it.
pub(crate) fn take_async_output(
    h_session: CK_SESSION_HANDLE,
    function: &str,
) -> Option<(*mut u8, usize)> {
    let mut outputs = lock_recovering(&ASYNC_OUTPUTS);
    let key = outputs.keys().find(|key| key.0 == h_session && key.1 == function).copied()?;
    let (address, capacity) = outputs.remove(&key)?;
    Some((std::ptr::with_exposed_provenance_mut(address), capacity))
}

pub(crate) fn remember_session_slot(h_session: CK_SESSION_HANDLE, slot_id: CK_SLOT_ID) {
    lock_recovering(&SESSION_SLOTS).insert(h_session, slot_id);
}

/// Whether `h_session` was opened through this shim and not since closed
/// (W1-L3-11: native error precedence needs session resolution before
/// mechanism validation). Every live session in this process passed through
/// `c_open_session` (which remembers it) and every close/evict path forgets
/// it, so "unknown" means the server would answer `SESSION_HANDLE_INVALID`
/// (or the handle never existed). A poisoned map recovers via
/// `lock_recovering` and is consulted normally — the recovered map holds
/// only committed entries, so the answer stays exact instead of fail-open.
pub(crate) fn is_session_known(h_session: CK_SESSION_HANDLE) -> bool {
    lock_recovering(&SESSION_SLOTS).contains_key(&h_session)
}

fn forget_session_slot(h_session: CK_SESSION_HANDLE) {
    set_signs_one_time_password(h_session, false);
    lock_recovering(&ASYNC_OUTPUTS).retain(|(session, _), _| *session != h_session);
    // F4 round-2: remove the membership and its suspect mark under the
    // canonical order, so a concurrent mark cannot recreate this
    // session's mark after the clear.
    let mut slots = lock_recovering(&SESSION_SLOTS);
    let mut suspect = lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE);
    slots.remove(&h_session);
    suspect.remove(&h_session);
}

/// Sessions retained by a failed close — singular or close-all batch —
/// whose fate is unknown (Q01-P2, extended to singular closes in round
/// 4): the outcome proves nothing terminal (an ambiguous
/// transport/protocol outcome still has the detached server close in
/// flight; a decoded backend failure may still settle late), so each
/// stays usable until one authoritative daemon verdict settles it
/// (evicted when confirmed dead, cleared when confirmed alive).
/// Bounded by live session count; entries clear on forget, evict, and
/// full cache resets alongside the maps they annotate.
///
/// Lock order (F4 round-2): every critical section spanning membership
/// (`SESSION_SLOTS`) and this map takes `SESSION_SLOTS` FIRST, then
/// this map — see `mark_slot_sessions_suspect`,
/// `mark_session_suspect`, `forget_session_slot`,
/// `evict_slot_session_caches`, and `clear_all_caches`. Single-map
/// readers take only their own lock. No path takes this map before
/// `SESSION_SLOTS`, so the order is deadlock-free.
static SUSPECT_AFTER_BATCH_FAILURE: PerProcess<Mutex<HashSet<CK_SESSION_HANDLE>>> =
    PerProcess::new();

/// Mark every session remembered on `slot_id` suspect (see the map
/// above). Called only when a close-all batch fails with retained
/// state — never on the steady-state path.
pub(crate) fn mark_slot_sessions_suspect(slot_id: CK_SLOT_ID) {
    // F4 round-2: collect and extend under the canonical order — a
    // removal cannot land between them and orphan a mark for a session
    // whose membership is already gone.
    let slots = lock_recovering(&SESSION_SLOTS);
    let mut suspect = lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE);
    let sessions: Vec<CK_SESSION_HANDLE> =
        slots.iter().filter(|(_, slot)| **slot == slot_id).map(|(session, _)| *session).collect();
    if sessions.is_empty() {
        return;
    }
    suspect.extend(sessions);
}

/// Mark one session suspect (see the map above) — the singular-close
/// counterpart of `mark_slot_sessions_suspect` (Q01 round 4). Called
/// only when a singular close retains its handle: an ambiguous
/// transport/protocol outcome (deadline, cancel, disconnect) whose
/// detached server close is still in flight, or a decoded backend
/// failure that proves nothing terminal. Membership-gated under the
/// canonical order: unknown handles are never marked, so a retained
/// outcome on an already-forgotten handle cannot orphan a mark.
pub(crate) fn mark_session_suspect(h_session: CK_SESSION_HANDLE) {
    let slots = lock_recovering(&SESSION_SLOTS);
    let mut suspect = lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE);
    if slots.contains_key(&h_session) {
        suspect.insert(h_session);
    }
}

/// Whether `h_session` was retained by a failed close (singular or
/// batch) and not yet reconciled against an authoritative daemon
/// verdict.
pub(crate) fn is_session_suspect(h_session: CK_SESSION_HANDLE) -> bool {
    lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE).contains(&h_session)
}

/// Drop the suspect mark: the session proved alive (or is being
/// forgotten/evicted, which implies settlement).
pub(crate) fn clear_session_suspect(h_session: CK_SESSION_HANDLE) {
    lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE).remove(&h_session);
}

/// Test-only atomic orphan probe (F4 round-2): whether `h_session`
/// carries a suspect mark without membership, read under the canonical
/// `SESSION_SLOTS` → `SUSPECT_AFTER_BATCH_FAILURE` lock order. The
/// interleave hammer samples this while marking races removal; separate
/// single-lock reads would TOCTOU and are not used.
#[cfg(test)]
pub(crate) fn session_suspect_without_membership(h_session: CK_SESSION_HANDLE) -> bool {
    let slots = lock_recovering(&SESSION_SLOTS);
    let suspect = lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE);
    suspect.contains(&h_session) && !slots.contains_key(&h_session)
}

/// Clear every per-session cache across all sessions.
///
/// W1-C6-04: the 16 two-call byte caches plus the encapsulate cache were
/// dead state (production only evicted them, never inserted or read), so
/// they are gone; only session ownership and message-operation
/// discriminators remain.
pub(crate) fn clear_all_caches() {
    {
        // F4 round-2: clear memberships and suspect marks under the
        // canonical order, so a concurrent mark cannot orphan.
        let mut slots = lock_recovering(&SESSION_SLOTS);
        let mut suspect = lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE);
        slots.clear();
        suspect.clear();
    }
    lock_recovering(&MESSAGE_OPERATION_STATES).clear();
    lock_recovering(&ONE_TIME_PASSWORD_SESSIONS).clear();
    lock_recovering(&ASYNC_OUTPUTS).clear();
}

/// Forget session ownership and all message-operation discriminators without
/// touching the disposable output caches.  Close uses this only for settled
/// outcomes (Q01 round 4): success or decoded backend RVs that prove the
/// handle dead. Ambiguous transport/protocol outcomes and other decoded
/// failures retain the state (marked suspect) so the daemon stays
/// authoritative — never evicted before settlement.
pub(crate) fn evict_session_authoritative_state(h_session: CK_SESSION_HANDLE) {
    forget_session_slot(h_session);
    evict_message_operations(h_session);
}

/// Forget session ownership and message-operation discriminators for sessions
/// opened on one slot.
///
/// Called from `c_close_all_sessions` only for settled outcomes (Q01):
/// success, or backend RVs that prove no server-side session can exist.
/// Ambiguous transport/protocol outcomes (Q01 round 4) and decoded
/// backend failures that leave survivors possible keep the state (marked
/// suspect) so the daemon stays authoritative — never evicted before
/// settlement.
pub(crate) fn evict_slot_session_caches(slot_id: CK_SLOT_ID) {
    let sessions = {
        // F4 round-2: remove the memberships and their suspect marks
        // under the canonical order (mirrors `forget_session_slot`), so
        // a concurrent mark cannot recreate a mark after its clear.
        let mut slots = lock_recovering(&SESSION_SLOTS);
        let mut suspect = lock_recovering(&SUSPECT_AFTER_BATCH_FAILURE);
        let sessions: Vec<_> = slots
            .iter()
            .filter(|(_, slot)| **slot == slot_id)
            .map(|(session, _)| *session)
            .collect();
        for session in &sessions {
            slots.remove(session);
            suspect.remove(session);
        }
        sessions
    };

    for session in sessions {
        evict_message_operations(session);
    }
}

pub fn runtime() -> &'static ShimRuntime {
    // F3: a CURRENT-THREAD runtime, not the multi-thread default of
    // `Runtime::new()`. This shim is loaded into arbitrary host applications as
    // a `cdylib`, and PKCS#11 applications commonly `fork()`. A multi-thread
    // runtime keeps worker threads and an internal blocking pool whose mutexes,
    // if held at the moment of `fork()`, are inherited locked-by-a-dead-thread in
    // the child and deadlock the next runtime call. A current-thread runtime owns
    // no background worker threads, so it cannot deadlock that way; the shim only
    // ever drives it via `block_on` (one request at a time), so it needs no
    // multi-thread executor. (Per PKCS#11, a forked child must still call
    // C_Initialize again before reusing the module; the daemon connection is
    // re-established by the shim's reconnect path.)
    //
    // Fork generation: a child whose pid differs from RUNTIME_PID leaks a
    // fresh runtime instead of inheriting the parent's dead I/O driver
    // (see RUNTIME_PTR). No lock: races are benign (each builder's
    // runtime is valid for its user), and a lock could wedge a child
    // forked mid-build.
    reclaim_after_fork();
    let pid = std::process::id();
    let ptr = RUNTIME_PTR.load(Ordering::Acquire);
    if !ptr.is_null() && RUNTIME_PID.load(Ordering::Acquire) == pid {
        // SAFETY: the pointer is either null or a leaked `Box<ShimRuntime>`
        // that is never mutated or freed; sharing it is sound, and the
        // pid tag proves it was built for this process.
        return unsafe { &*ptr };
    }
    let fresh = Box::leak(Box::new(ShimRuntime(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to create tokio runtime"),
    )));
    RUNTIME_PTR.store(fresh as *mut ShimRuntime, Ordering::Release);
    RUNTIME_PID.store(pid, Ordering::Release);
    fresh
}

/// Loud warning when `PKCS11_PROXY_CONNECT_TIMEOUT` is set but not a
/// valid second count (W1-L8-15). Returns `None` when the var is unset
/// or parses — the call site logs `Some` via `tracing::warn!` and the
/// value still falls back to the 5 s default, but never silently.
pub(crate) fn connect_timeout_warning(raw: Option<&str>) -> Option<String> {
    match raw {
        None => None,
        Some(value) => match value.parse::<u64>() {
            Ok(_) => None,
            Err(_) => Some(format!(
                "PKCS11_PROXY_CONNECT_TIMEOUT={value:?} is not a valid number of seconds; \
                 using default 5"
            )),
        },
    }
}

fn connect_client_from_env() -> Result<Pkcs11Client, CkRv> {
    // W1-L8-02: a malformed endpoint (e.g. tls:// socket) fails the
    // connect outright — never dial a fallback on the caller's behalf.
    // The parse error is already logged loudly by the resolver.
    let endpoint = resolve_endpoint_from_env().map_err(|_| CkRv::DEVICE_ERROR)?;
    let timeout_raw = std::env::var("PKCS11_PROXY_CONNECT_TIMEOUT").ok();
    if let Some(warning) = connect_timeout_warning(timeout_raw.as_deref()) {
        tracing::warn!("{warning}");
    }
    let timeout_secs: u64 = timeout_raw.as_deref().and_then(|s| s.parse().ok()).unwrap_or(5);
    let tls_files =
        pkcs11_proxy_ng_client::tls::ClientTlsFiles::from_env().map_err(|_| CkRv::DEVICE_ERROR)?;
    let rt = runtime();
    let result = rt
        .block_on(async { connect_with_retry(&endpoint, tls_files, timeout_secs).await })
        .map_err(|_| CkRv::DEVICE_ERROR);
    // W1-C7-01: cache only the failure; any success invalidates.
    match &result {
        Ok(_) => clear_pre_init_connect_failure(),
        Err(_) => record_pre_init_connect_failure(&endpoint),
    }
    result
}

/// Resolve the daemon endpoint from environment variables.
///
/// Precedence:
///   1. `PKCS11_PROXY_ENDPOINT` (canonical, accepts `http://...` and
///      `https://...`).
///   2. `PKCS11_PROXY_SOCKET` (back-compat with the old C pkcs11-proxy,
///      `tcp://host:port` → `http://host:port`). The legacy `tls://`
///      prefix is intentionally NOT supported here: the new shim uses
///      mTLS configured via `PKCS11_PROXY_TLS_*` env vars rather than
///      TLS-PSK. A `tls://` URL is a loud error (W1-L8-02): it must
///      never fall through to the default endpoint, which would
///      silently connect to the wrong daemon with no TLS.
///   3. Default `http://127.0.0.1:7512`.
///
/// Returns `Err` (naming the variable and the offending value class) for
/// a `tls://` socket instead of producing any connection string.
pub(crate) fn resolve_endpoint_from_env() -> Result<String, String> {
    if let Ok(endpoint) = std::env::var("PKCS11_PROXY_ENDPOINT") {
        if std::env::var_os("PKCS11_PROXY_SOCKET").is_some() {
            tracing::debug!(
                "PKCS11_PROXY_ENDPOINT and PKCS11_PROXY_SOCKET both set; \
                 PKCS11_PROXY_ENDPOINT wins"
            );
        }
        return Ok(endpoint);
    }
    if let Ok(socket) = std::env::var("PKCS11_PROXY_SOCKET") {
        // Never emit the raw socket: it may carry userinfo credentials
        // (see `redact_endpoint_userinfo`).
        let shown = redact_endpoint_userinfo(&socket);
        if let Some(rest) = socket.strip_prefix("tcp://") {
            let translated = format!("http://{rest}");
            tracing::info!(
                socket = %shown,
                endpoint = %redact_endpoint_userinfo(&translated),
                "translating legacy PKCS11_PROXY_SOCKET to PKCS11_PROXY_ENDPOINT"
            );
            return Ok(translated);
        }
        if socket.starts_with("tls://") {
            let msg = format!(
                "PKCS11_PROXY_SOCKET has unsupported tls:// endpoint {shown:?}; \
                 use PKCS11_PROXY_ENDPOINT=https://... and PKCS11_PROXY_TLS_* env vars for mTLS"
            );
            tracing::error!(socket = %shown, "{msg}");
            return Err(msg);
        }
        tracing::warn!(
            socket = %shown,
            "PKCS11_PROXY_SOCKET must use tcp:// prefix; ignoring"
        );
    }
    Ok("http://127.0.0.1:7512".to_string())
}

/// Establish the gRPC client connection with retry.
///
/// Must be called **outside** any `runtime().block_on()` context to avoid
/// a nested-`block_on` panic.  `c_initialize` calls this before entering
/// its own `block_on` block; every subsequent `client()` call returns the
/// cached value until `C_Finalize` marks it stale.
///
/// Returns `Err(CkRv::DEVICE_ERROR)` if all connect attempts fail
/// (instead of panicking).
///
/// Uses `CLIENT_INIT` mutex so that concurrent callers serialize, and a
/// failed init is retried on the next call (not cached).
pub fn ensure_client_connected() -> Result<(), CkRv> {
    // Reclaim first: a forked child has no connection and must not see the
    // parent's flags.
    reclaim_after_fork();
    // Fast path: already connected.
    if CLIENT.get().is_some() && !CLIENT_RECONNECT_REQUIRED.load(Ordering::Acquire) {
        // Connected means reachable: no failure stays cached (W1-C7-01).
        clear_pre_init_connect_failure();
        return Ok(());
    }
    // Slow path: serialize init attempts.
    let _guard = CLIENT_INIT.lock().unwrap_or_else(|e| e.into_inner());
    // Re-check after acquiring the lock (another thread may have succeeded).
    if let Some(existing) = CLIENT.get() {
        if !CLIENT_RECONNECT_REQUIRED.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut client = connect_client_from_env()?;
        runtime().block_on(async {
            let mut guard = existing.lock().await;
            // W1-L6-29: preserve the logical session across the swap. The
            // reconnect may run mid-session (steady-state data plane), and
            // a fresh client carries no context id — dropping it would
            // orphan the server context (later calls, including finalize,
            // short-circuit locally and never reach the daemon).
            let context_id = guard.context_id_opt();
            client.restore_context_id(context_id);
            *guard = client;
        });
        CLIENT_RECONNECT_REQUIRED.store(false, Ordering::Release);
        return Ok(());
    }
    let client = connect_client_from_env()?;
    // Store the connected client; ignore the error (another winner is fine).
    let _ = CLIENT.set(tokio::sync::Mutex::new(client));
    CLIENT_RECONNECT_REQUIRED.store(false, Ordering::Release);
    Ok(())
}

/// Returns the lazily-connected gRPC client.
///
/// Panics if called before `ensure_client_connected()`.
pub fn client() -> &'static tokio::sync::Mutex<Pkcs11Client> {
    CLIENT.get().expect("BUG: client() called before ensure_client_connected()")
}

/// Non-panicking client accessor, test-only: `None` until the first
/// successful `ensure_client_connected`. Tests that must observe a held
/// server context WITHOUT trusting the init flag (Q02 no-admission
/// proof) use this instead of [`client`], so an admit-then-cleanup
/// defect (admit, finalize, clear the flag, return `BAD`) cannot hide
/// behind a cleared flag.
#[cfg(test)]
pub(crate) fn try_client() -> Option<&'static tokio::sync::Mutex<Pkcs11Client>> {
    CLIENT.get()
}

/// Bounded exponential backoff with jitter, matching the resilience
/// contract:
///
/// * Attempt 1: no delay (immediate connect).
/// * Attempt N≥2: delay = min(`INITIAL_BACKOFF` × 2^(N−2), `MAX_BACKOFF`)
///   with ±`JITTER_PCT`% multiplicative jitter applied on each attempt.
///   The jitter prevents many shims that all dropped connection at the
///   same time (e.g. after a daemon pod restart) from re-dialing in
///   lock-step.
///
/// Iterations are capped at `MAX_ATTEMPTS` so a permanently-unreachable
/// endpoint can't block the C_Initialize call forever.
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const JITTER_PCT: u32 = 20;
const MAX_ATTEMPTS: u32 = 10;

/// Return the backoff delay for attempt `n` (0-indexed). Attempt 0 is
/// immediate. The deterministic part (`base`) is exposed so unit tests
/// can verify the doubling+cap without depending on jitter randomness.
fn backoff_for_attempt(n: u32) -> Duration {
    if n == 0 {
        return Duration::ZERO;
    }
    let base = backoff_base(n);
    apply_jitter(base, JITTER_PCT)
}

fn backoff_base(n: u32) -> Duration {
    // Doubling pattern, capped at MAX_BACKOFF. checked_pow guards against
    // overflow at very high attempt numbers.
    let exp = n.saturating_sub(1);
    let factor = 1u64.checked_shl(exp.min(63)).unwrap_or(u64::MAX);
    let millis =
        INITIAL_BACKOFF.as_millis().saturating_mul(factor as u128).min(MAX_BACKOFF.as_millis())
            as u64;
    Duration::from_millis(millis)
}

fn apply_jitter(base: Duration, jitter_pct: u32) -> Duration {
    if jitter_pct == 0 || base.is_zero() {
        return base;
    }
    // Lightweight LCG-style jitter seeded by the wall clock nanosecond
    // count. We intentionally avoid adding a `rand` dependency for this
    // single use; the jitter doesn't need cryptographic randomness — it
    // just needs to decorrelate concurrent shims.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mixed = nanos.wrapping_add(pid);
    let pct_range = (jitter_pct as u64) * 2; // ±jitter_pct
    let offset_pct = (mixed as u64) % pct_range; // 0..pct_range
    let signed_pct = offset_pct as i64 - jitter_pct as i64; // -jitter_pct..jitter_pct
    let base_millis = base.as_millis() as i64;
    let delta = base_millis * signed_pct / 100;
    let total = (base_millis + delta).max(0) as u64;
    Duration::from_millis(total)
}

/// Connect to the daemon with bounded exponential backoff + jitter.
///
/// Returns `Ok` on the first successful attempt, `Err` after
/// `MAX_ATTEMPTS` failures. Each attempt's connect call is itself
/// bounded by `timeout_secs` so a hung TCP handshake cannot block the
/// retry loop indefinitely.
///
/// `PKCS11_PROXY_CONNECT_ATTEMPTS` lowers the attempt cap (clamped to
/// `1..=MAX_ATTEMPTS`) for deployments — and the test suite — that
/// must fail fast on an unreachable daemon. It cannot raise the cap:
/// the resilience contract's bound on how long `C_Initialize` can
/// block stays intact.
pub(crate) fn connect_attempts_from_value(raw: Option<&str>) -> u32 {
    raw.and_then(|s| s.trim().parse::<u32>().ok())
        .map(|n| n.clamp(1, MAX_ATTEMPTS))
        .unwrap_or(MAX_ATTEMPTS)
}

/// Loud warning when `PKCS11_PROXY_CONNECT_ATTEMPTS` is set but not a
/// valid attempt count (W1-L8-15). The parse predicate matches
/// [`connect_attempts_from_value`] exactly (trimmed `u32`), so the
/// warning fires exactly when the default engages. Clamping is
/// documented behavior and stays silent.
pub(crate) fn connect_attempts_warning(raw: Option<&str>) -> Option<String> {
    match raw {
        None => None,
        Some(value) => match value.trim().parse::<u32>() {
            Ok(_) => None,
            Err(_) => Some(format!(
                "PKCS11_PROXY_CONNECT_ATTEMPTS={value:?} is not a valid attempt count; \
                 using default {MAX_ATTEMPTS}"
            )),
        },
    }
}

/// Strip `user:password@` userinfo from an endpoint before it reaches a
/// log or error string. The resolver passes `PKCS11_PROXY_ENDPOINT`
/// through verbatim and tonic accepts userinfo URIs, so the raw string
/// must never be emitted; the host stays visible for diagnosis.
/// Authority parsing: the scheme is valid only as the initial
/// component (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` before the
/// first `://`), so a later `://` in a path, query, or fragment can
/// never hijack recognition. Without a valid scheme, a leading `//`
/// still opens an authority section. Otherwise, an invalid but
/// scheme-like prefix (e.g. `1http://`, `bad_scheme://`) still splits
/// at the first `://`: tonic accepts these, so redacting the authority
/// after it is the conservative choice over risking a userinfo leak.
/// The authority ends at the first `/`, `?`, or `#`, and userinfo runs
/// to the LAST `@` inside it — the host never contains `@` while
/// passwords in the wild do.
/// Split `scheme://rest` only when `scheme` is a valid initial URI
/// scheme; otherwise return `None` so the caller falls back to the
/// leading-`//`, invalid-scheme-like, or schemeless parse. Slicing is
/// ASCII-safe: both the scheme alphabet and the `://` separator are
/// single-byte.
fn split_valid_scheme(endpoint: &str) -> Option<(&str, &str)> {
    let end = endpoint.find("://")?;
    let scheme = &endpoint[..end];
    let mut chars = scheme.chars();
    let head_valid = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic());
    let tail_valid = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if head_valid && tail_valid { Some(endpoint.split_at(end + 3)) } else { None }
}

fn redact_endpoint_userinfo(endpoint: &str) -> String {
    let (prefix, rest) = match split_valid_scheme(endpoint) {
        Some((prefix, rest)) => (prefix, rest),
        None => match endpoint.strip_prefix("//") {
            Some(stripped) => ("//", stripped),
            // Invalid but scheme-like initial prefix (e.g. `1http://`):
            // the "://" must precede any '/', '?', '#', or '@' — a
            // later one belongs to a path/query/fragment, and an
            // earlier '@' means schemeless userinfo; both fall through
            // to the schemeless parse instead of hijacking the split.
            None => match endpoint.find("://") {
                Some(i) if endpoint[..i].find(&['/', '?', '#', '@'][..]).is_none() => {
                    endpoint.split_at(i + 3)
                }
                _ => ("", endpoint),
            },
        },
    };
    let auth_end = rest.find(&['/', '?', '#'][..]).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(auth_end);
    let Some(at) = authority.rfind('@') else {
        return endpoint.to_string();
    };
    format!("{prefix}***@{}{suffix}", &authority[at + 1..])
}

/// Final error after the retry loop exhausts its attempts: names the
/// endpoint, the attempt count, and the last observed failure so the
/// operator can tell "daemon down" from "TLS misconfigured" from
/// "handshake hanging" without re-running at debug level.
pub(crate) fn connect_exhausted_message(
    endpoint: &str,
    max_attempts: u32,
    last_error: Option<&str>,
) -> String {
    let endpoint = redact_endpoint_userinfo(endpoint);
    match last_error {
        Some(last) => {
            format!("all {max_attempts} connect attempts to {endpoint} failed; last error: {last}")
        }
        None => format!("all {max_attempts} connect attempts to {endpoint} failed"),
    }
}

/// The timeouts for the parts of one connection attempt. The attempt as a whole
/// ends after `total`, so no part may end it earlier.
fn connect_timeouts(total: Duration) -> ConnectTimeouts {
    let defaults = ConnectTimeouts::default();
    ConnectTimeouts { connect: total, tls_handshake: defaults.tls_handshake.max(total), ..defaults }
}

async fn connect_with_retry(
    endpoint: &str,
    tls_files: Option<pkcs11_proxy_ng_client::tls::ClientTlsFiles>,
    timeout_secs: u64,
) -> Result<Pkcs11Client, String> {
    #[cfg(test)]
    CONNECT_SERIES.fetch_add(1, Ordering::Relaxed);
    let connect_timeout = Duration::from_secs(timeout_secs);
    let attempts_raw = std::env::var("PKCS11_PROXY_CONNECT_ATTEMPTS").ok();
    if let Some(warning) = connect_attempts_warning(attempts_raw.as_deref()) {
        tracing::warn!("{warning}");
    }
    let max_attempts = connect_attempts_from_value(attempts_raw.as_deref());
    let mut last_failure: Option<String> = None;

    for attempt in 0..max_attempts {
        let delay = backoff_for_attempt(attempt);
        if !delay.is_zero() {
            tracing::debug!(
                attempt = attempt + 1,
                backoff_ms = delay.as_millis() as u64,
                "gRPC reconnect: sleeping before next attempt"
            );
            tokio::time::sleep(delay).await;
        }

        let connect = Pkcs11Client::connect_with_timeouts(
            endpoint,
            tls_files.clone(),
            connect_timeouts(connect_timeout),
        );
        match tokio::time::timeout(connect_timeout, connect).await {
            Ok(Ok(client)) => return Ok(client),
            Ok(Err(e)) => {
                tracing::warn!(
                    attempt = attempt + 1,
                    max_attempts,
                    error = %e,
                    "gRPC connect failed, retrying"
                );
                last_failure = Some(e.to_string());
            }
            Err(_) => {
                tracing::warn!(
                    attempt = attempt + 1,
                    max_attempts,
                    timeout_secs,
                    "gRPC connect timed out, retrying"
                );
                last_failure = Some(format!("connect timed out after {timeout_secs}s"));
            }
        }
    }
    // The caller maps this Err to CkRv::DEVICE_ERROR and drops the
    // string, so log the summary here: it is the only place the
    // endpoint/attempts/last-error diagnosis reaches the operator.
    let exhausted = connect_exhausted_message(endpoint, max_attempts, last_failure.as_deref());
    tracing::warn!("{exhausted}");
    Err(exhausted)
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    #[test]
    fn first_attempt_is_immediate() {
        // `backoff_for_attempt(0)` is the public contract — attempt 0
        // (the very first connect) takes no delay. `backoff_base`'s
        // own n=0 value is unused; the wrapper short-circuits.
        assert_eq!(backoff_for_attempt(0), Duration::ZERO);
    }

    #[test]
    fn second_attempt_starts_at_initial_backoff() {
        assert_eq!(backoff_base(1), INITIAL_BACKOFF);
    }

    #[test]
    fn base_doubles_until_cap() {
        assert_eq!(backoff_base(1), Duration::from_millis(100));
        assert_eq!(backoff_base(2), Duration::from_millis(200));
        assert_eq!(backoff_base(3), Duration::from_millis(400));
        assert_eq!(backoff_base(4), Duration::from_millis(800));
        assert_eq!(backoff_base(5), Duration::from_millis(1600));
        assert_eq!(backoff_base(6), Duration::from_millis(3200));
        // Attempt 7's doubled value (6400 ms) exceeds MAX_BACKOFF.
        assert_eq!(backoff_base(7), MAX_BACKOFF);
        assert_eq!(backoff_base(20), MAX_BACKOFF);
    }

    #[test]
    #[cfg_attr(miri, ignore = "apply_jitter uses SystemTime::now which miri isolates")]
    fn jitter_stays_within_band() {
        let base = Duration::from_millis(1000);
        // Sample many times so any randomness in the jitter source
        // would surface as an outlier.
        for _ in 0..1000 {
            let d = apply_jitter(base, JITTER_PCT);
            let millis = d.as_millis() as u64;
            assert!(
                (800..=1200).contains(&millis),
                "{millis}ms is outside the ±{JITTER_PCT}% band around {}ms",
                base.as_millis()
            );
        }
    }

    #[test]
    fn jitter_at_zero_disables_offset() {
        let base = Duration::from_millis(1000);
        assert_eq!(apply_jitter(base, 0), base);
    }

    #[test]
    fn jitter_on_zero_delay_stays_zero() {
        assert_eq!(apply_jitter(Duration::ZERO, JITTER_PCT), Duration::ZERO);
    }

    #[test]
    fn connect_attempts_defaults_to_max() {
        assert_eq!(connect_attempts_from_value(None), MAX_ATTEMPTS);
    }

    #[test]
    fn connect_attempts_accepts_lower_values() {
        assert_eq!(connect_attempts_from_value(Some("1")), 1);
        assert_eq!(connect_attempts_from_value(Some("3")), 3);
    }

    #[test]
    fn connect_attempts_clamps_zero_to_one() {
        assert_eq!(connect_attempts_from_value(Some("0")), 1);
    }

    #[test]
    fn connect_attempts_cannot_exceed_contract_cap() {
        assert_eq!(connect_attempts_from_value(Some("50")), MAX_ATTEMPTS);
    }

    #[test]
    fn connect_attempts_ignores_unparseable_values() {
        assert_eq!(connect_attempts_from_value(Some("junk")), MAX_ATTEMPTS);
        assert_eq!(connect_attempts_from_value(Some("")), MAX_ATTEMPTS);
        assert_eq!(connect_attempts_from_value(Some("-2")), MAX_ATTEMPTS);
    }

    #[test]
    #[cfg_attr(miri, ignore = "backoff_for_attempt calls apply_jitter (uses SystemTime::now)")]
    fn backoff_for_attempt_is_within_jittered_band() {
        // Attempts 1..MAX_ATTEMPTS — every value should be within ±JITTER_PCT
        // of the base for that attempt (and base is bounded by MAX_BACKOFF).
        for n in 1..MAX_ATTEMPTS {
            let base = backoff_base(n).as_millis() as i128;
            let actual = backoff_for_attempt(n).as_millis() as i128;
            let band = base * JITTER_PCT as i128 / 100;
            assert!(
                actual >= base - band && actual <= base + band,
                "attempt {n}: actual {actual}ms outside [{}..={}]",
                base - band,
                base + band,
            );
        }
    }
}

#[cfg(test)]
mod env_warning_tests {
    use super::*;

    // W1-L8-15: an invalid PKCS11_PROXY_CONNECT_TIMEOUT must produce a
    // loud naming warning (the value still falls back to the default,
    // but never silently).
    #[test]
    fn connect_timeout_warning_names_invalid_value() {
        let warning =
            connect_timeout_warning(Some("junk")).expect("invalid timeout must warn loudly");
        assert!(
            warning.contains("PKCS11_PROXY_CONNECT_TIMEOUT") && warning.contains("junk"),
            "warning must name the var and the value, got: {warning}"
        );
    }

    #[test]
    fn connect_timeout_warning_silent_when_valid_or_unset() {
        assert_eq!(connect_timeout_warning(None), None);
        assert_eq!(connect_timeout_warning(Some("10")), None);
    }

    #[test]
    fn no_part_of_a_connection_attempt_ends_before_its_timeout() {
        for secs in [1, 5, 30] {
            let total = Duration::from_secs(secs);
            let parts = connect_timeouts(total);
            assert_eq!(parts.connect, total);
            assert_eq!(parts.tls_handshake, total.max(Duration::from_secs(10)));
        }
    }

    // W1-L8-15: same loud-warning contract for
    // PKCS11_PROXY_CONNECT_ATTEMPTS. Clamping (0 → 1, >max → max) is
    // documented behavior and stays silent; only unparseable values warn.
    #[test]
    fn connect_attempts_warning_names_invalid_value() {
        let warning =
            connect_attempts_warning(Some("junk")).expect("invalid attempts must warn loudly");
        assert!(
            warning.contains("PKCS11_PROXY_CONNECT_ATTEMPTS") && warning.contains("junk"),
            "warning must name the var and the value, got: {warning}"
        );
    }

    #[test]
    fn connect_attempts_warning_silent_when_valid_unset_or_clamped() {
        assert_eq!(connect_attempts_warning(None), None);
        assert_eq!(connect_attempts_warning(Some("3")), None);
        assert_eq!(connect_attempts_warning(Some("0")), None);
        assert_eq!(connect_attempts_warning(Some("50")), None);
    }

    // W1-C6-05: the pid-claim loop retries a spuriously-failing weak CAS
    // instead of skipping the fork reset for that call.
    #[test]
    fn claim_pid_slot_claims_once_then_observes() {
        use std::sync::atomic::AtomicU32;
        let slot = AtomicU32::new(0);
        assert!(super::claim_pid_slot(&slot, 123), "first claim must win");
        assert_eq!(slot.load(std::sync::atomic::Ordering::Relaxed), 123);
        assert!(
            !super::claim_pid_slot(&slot, 123),
            "re-claim for the same pid observes, not resets"
        );
    }

    #[test]
    fn claim_pid_slot_concurrent_claims_terminate() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};
        let slot = Arc::new(AtomicU32::new(0));
        let wins = Arc::new(AtomicU32::new(0));
        std::thread::scope(|scope| {
            for thread in 0..8 {
                let slot = Arc::clone(&slot);
                let wins = Arc::clone(&wins);
                scope.spawn(move || {
                    // Distinct pids per thread; every call must either win
                    // the claim or observe a winner — never spin forever and
                    // never report a win it did not perform.
                    for round in 0..50 {
                        let pid = 1000 + thread * 100 + round;
                        if super::claim_pid_slot(&slot, pid) {
                            wins.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        let final_pid = slot.load(Ordering::Relaxed);
        assert!(
            (1000..1800).contains(&final_pid),
            "slot must hold exactly one claimant's pid, got {final_pid}"
        );
        assert!(wins.load(Ordering::Relaxed) > 0, "some claim must have won");
    }
}

#[cfg(test)]
mod connect_retry_tests {
    use super::*;

    // Connect-retry UX: the exhausted error must name the endpoint, the
    // attempt count, and the last observed failure, so the operator can
    // tell "daemon down" from "TLS misconfigured" from "handshake
    // hanging" without re-running at debug level.
    #[test]
    fn exhausted_message_names_endpoint_attempts_and_last_error() {
        let message =
            connect_exhausted_message("https://daemon:8443", 10, Some("connection refused"));
        assert!(
            message.contains("https://daemon:8443")
                && message.contains("10")
                && message.contains("connection refused"),
            "exhausted error must name endpoint, attempts, and last error, got: {message}"
        );
    }

    #[test]
    fn exhausted_message_without_last_error_omits_suffix() {
        let message = connect_exhausted_message("https://daemon:8443", 10, None);
        assert!(
            message.contains("https://daemon:8443") && !message.contains("last error"),
            "error without a last failure must still name the endpoint, got: {message}"
        );
    }

    // Endpoint credentials must never reach the log: the resolver
    // passes PKCS11_PROXY_ENDPOINT through verbatim and tonic accepts
    // userinfo URIs, so userinfo is redacted at the single choke point.
    #[test]
    fn exhausted_message_redacts_endpoint_userinfo() {
        let message = connect_exhausted_message(
            "https://sentinel-user:sentinel-pass-9f3@daemon:8443",
            10,
            Some("connection refused"),
        );
        assert!(
            message.contains("daemon:8443")
                && !message.contains("sentinel-user")
                && !message.contains("sentinel-pass-9f3"),
            "exhausted error must redact userinfo but keep the host, got: {message}"
        );
    }

    // Authority/userinfo delimitation: the authority ends at the first
    // '/', '?', or '#', and userinfo (if any) runs to the LAST '@'
    // inside it — the host never contains '@' while passwords in the
    // wild do. Schemeless and network-path forms redact too; '@'
    // outside the authority and userinfo-free endpoints pass through
    // byte-identical.
    #[test]
    fn redaction_delimits_authority() {
        let cases = [
            ("https://user:p@ss@daemon:8443", "https://***@daemon:8443"),
            ("user:R3_SECRET@daemon:8443", "***@daemon:8443"),
            ("//user:R3_SECRET@daemon:8443", "//***@daemon:8443"),
            // A later "://" must not hijack scheme recognition: the
            // scheme is valid only as the initial component.
            ("//user:R3_SECRET@daemon:8443/path://segment", "//***@daemon:8443/path://segment"),
            (
                "https://daemon:8443?email=alice@example.invalid",
                "https://daemon:8443?email=alice@example.invalid",
            ),
            (
                "https://daemon:8443?next=https://other.invalid/",
                "https://daemon:8443?next=https://other.invalid/",
            ),
            ("daemon:8443?x=://y", "daemon:8443?x=://y"),
            // Schemeless inputs with a later "://" in a path, query, or
            // fragment: the fallback must not split there (round 6).
            ("user:R3_SECRET@daemon:7512/path://segment", "***@daemon:7512/path://segment"),
            (
                "user:R3_SECRET@daemon:7512?next=https://other.invalid/",
                "***@daemon:7512?next=https://other.invalid/",
            ),
            ("user:R3_SECRET@daemon:7512#next://x", "***@daemon:7512#next://x"),
            ("daemon:8443/path://segment", "daemon:8443/path://segment"),
            // Credentials preceding "://" are schemeless userinfo, not
            // part of an invalid scheme (round 7). The split keeps the
            // conservative shape: secret gone, host visible.
            ("user:R3_SECRET@daemon:7512://segment", "***@daemon:7512://segment"),
            ("user:R3_SECRET@http://daemon:7512", "***@http://daemon:7512"),
            // Invalid but scheme-like prefixes: tonic still accepts
            // these, so the authority after the first "://" redacts
            // rather than risk leaking userinfo (round 5).
            ("1http://user:SENTINEL@daemon:7512", "1http://***@daemon:7512"),
            ("bad_scheme://user:SENTINEL@daemon:7512", "bad_scheme://***@daemon:7512"),
            ("https://daemon:8443/path@document", "https://daemon:8443/path@document"),
            ("unix:/tmp/daemon@domain.sock", "unix:/tmp/daemon@domain.sock"),
            ("https://user:p@[::1]:8443", "https://***@[::1]:8443"),
            ("http://127.0.0.1:7512", "http://127.0.0.1:7512"),
        ];
        for (input, expected) in cases {
            assert_eq!(redact_endpoint_userinfo(input), expected, "input: {input}");
        }
    }
}

#[cfg(test)]
mod suspect_tests {
    use super::*;

    #[test]
    fn slot_evict_clears_suspect_marks() {
        // F4: `evict_slot_session_caches` must clear suspect marks like
        // `forget_session_slot` does (the map's documented contract:
        // entries clear on forget, evict, and full resets). Otherwise a
        // leaked mark can mis-mark a recycled numeric handle suspect.
        let _guard = crate::tests::shim_state_test_guard();
        clear_all_caches();
        let slot = 41 as CK_SLOT_ID;
        let session = 4242 as CK_SESSION_HANDLE;
        remember_session_slot(session, slot);
        mark_slot_sessions_suspect(slot);
        assert!(is_session_suspect(session), "setup: session must read suspect");
        evict_slot_session_caches(slot);
        assert!(!is_session_known(session), "evict must forget session ownership");
        assert!(!is_session_suspect(session), "evict must clear the suspect mark with the session");
        clear_all_caches();
    }
}
