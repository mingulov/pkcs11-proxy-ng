//! Dynamic interface probe — queries the backend for interface capabilities
//! and caches patched function lists that NULL-out functions the backend
//! does not support.
//!
//! The probe is lazy: `ensure_probed()` runs the RPC at most once until
//! `clear_cache()` or `reprobe()` is called. Pre-`C_Initialize` callers
//! get the static (all-non-null) function lists; post-`C_Initialize`
//! callers get the patched versions.

use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use cryptoki_sys::*;
use pkcs11_proxy_ng_client::BackendInterface;
use pkcs11_proxy_ng_types::MechanismRegistry;
use pkcs11_proxy_ng_types::shape_descriptors::ParamAbi;

use crate::function_registry::{build_function_list, build_function_list_3_x};
use crate::per_process::PerProcess;
use crate::state;

/// Tracks the registry revision the shim most-recently installed. Used
/// only to log a WARN when consecutive probes deliver different
/// revisions in the same shim lifetime — usually an HA-daemon
/// `mechanism_params.toml` drift, occasionally an operator-driven
/// SIGHUP reload that landed between probes.
static LAST_REGISTRY_REVISION: PerProcess<Mutex<Option<String>>> = PerProcess::new();

// ---------------------------------------------------------------------------
// Cached state
// ---------------------------------------------------------------------------

/// Holds the probed function lists and the interface catalog built from them.
struct InterfaceState {
    fl_2_40: CK_FUNCTION_LIST,
    fl_3_0: CK_FUNCTION_LIST_3_0,
    /// PKCS#11 3.1 is layout-identical to 3.0 (no new functions), so the
    /// 3.1 entry reuses the 3.0 list type stamped with version {3,1}.
    fl_3_1: CK_FUNCTION_LIST_3_0,
    fl_3_2: CK_FUNCTION_LIST_3_2,
    catalog: [CK_INTERFACE; 4],
    /// Number of interfaces the backend actually supports (1 to 4).
    count: CK_ULONG,
    /// Whether the backend reported a 3.0-compatible interface.
    has_3_0: bool,
    /// Whether the backend reported a 3.1 interface (W1-L5-01).
    has_3_1: bool,
    /// Whether the backend reported a 3.2-compatible interface.
    has_3_2: bool,
    /// Advertised separately from function-list availability because every
    /// message call must fail closed against an older daemon.
    pointer_safe_message_parameters: bool,
}

// CK_INTERFACE contains raw pointers that are always to `'static` memory
// owned by this module, so Send + Sync are safe.
unsafe impl Send for InterfaceState {}
unsafe impl Sync for InterfaceState {}

static INTERFACE_STATE: RwLock<Option<&'static InterfaceState>> = RwLock::new(None);

/// Serializes probe-and-install sequences (W1-C7-10).
///
/// A probe has global side effects — backend-ABI recording and registry
/// install happen inside `probe_backend`, before the function lists are
/// installed. Two concurrent probes could otherwise cross-pair: the
/// loser's ABI/registry with the winner's function lists. `ensure_probed`
/// and `reprobe` hold this across probe + install, and `clear_cache`
/// holds it across the clear, so install/clear never interleave. Always
/// the outermost lock (taken before `INTERFACE_STATE`). It is held during the
/// probe RPC, so a forked child must not inherit it.
static PROBE_INSTALL_LOCK: PerProcess<Mutex<()>> = PerProcess::new();

/// Backend `sizeof(CK_ULONG)` advertised by the daemon at probe (ADR-0011 D2).
/// `0` = not yet probed, or a daemon predating the advertisement; readers fall
/// back to 8 bytes (D9).
static BACKEND_ULONG_SIZE: AtomicUsize = AtomicUsize::new(0);
static BACKEND_ATTRIBUTE_STRIDE: AtomicUsize = AtomicUsize::new(0);
/// Message-parameter capability word (Q01 round 6): a single atomic so
/// publication and invalidation can never tear into `cap=false/dirty=false`
/// (which skipped re-qualification indefinitely and FNS-blocked surviving
/// message operations). `ABSENT` is genuine lack (or pre-probe / fresh
/// lifetime): fail closed with no per-call RPC. `QUALIFIED` is a live
/// daemon acknowledgement. `DIRTY` is a qualification dropped by transport
/// loss, re-qualified from a fresh daemon advertisement before message
/// calls may proceed; a failed re-qualification leaves it set so the next
/// message call retries — recovery is never silently abandoned.
const MESSAGE_CAPABILITY_ABSENT: u8 = 0;
const MESSAGE_CAPABILITY_QUALIFIED: u8 = 1;
const MESSAGE_CAPABILITY_DIRTY: u8 = 2;
static MESSAGE_CAPABILITY: AtomicU8 = AtomicU8::new(MESSAGE_CAPABILITY_ABSENT);
/// Bumped on every invalidation (and fresh-lifetime reset). Probe-reply
/// installs carry the epoch sampled immediately before their RPC and are
/// rejected when an invalidation landed after the sample, so a superseded
/// reply can never erase a newer dirty mark. Installs never bump it.
static MESSAGE_CAPABILITY_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Serializes capability writers so an install's epoch check and state
/// store are atomic with respect to a concurrent invalidation's epoch
/// bump and state store. Readers use the single-word atomic load and
/// never take this lock; holders never RPC, await, or take another
/// lock, so the transport hook cannot deadlock on it.
static MESSAGE_CAPABILITY_WRITE_LOCK: PerProcess<Mutex<()>> = PerProcess::new();
/// Daemon-advertised `mechanism_parameter_transport_version` discovery
/// capability (R5/F1; S2 §3 monotonic capabilities). `0` = not yet probed,
/// or a daemon predating the advertisement (legacy encoding); readers
/// treat it as "no v1".
static MECHANISM_PARAMETER_TRANSPORT_VERSION: AtomicU32 = AtomicU32::new(0);
/// Daemon-advertised `backend_mechanism_abi` discovery value (Q04/AP-01;
/// S2 §3): the backend's native v1 ABI as a `ParamAbi` discriminant
/// (1-4), or `0` = not yet probed, or a daemon predating the field, or an
/// advertisement that failed coherence validation. Readers treat `0` as
/// "unknown" and fail closed for struct prefixes. Installed under
/// [`PROBE_INSTALL_LOCK`] with the width/stride snapshot, so the probe
/// state is always coherent.
static BACKEND_MECHANISM_ABI: AtomicU32 = AtomicU32::new(0);

/// Whether the daemon acknowledged the shape-bound message-parameter contract.
/// Absence and an in-progress/failed reprobe are both fail-closed.
///
/// This reads the cached qualification only. Message entry points must use
/// [`qualified_pointer_safe_message_parameters`] instead so a qualification
/// dropped by a transport failure is re-qualified from a fresh daemon
/// advertisement rather than failing locally for the rest of the lifetime.
pub fn pointer_safe_message_parameters() -> bool {
    MESSAGE_CAPABILITY.load(Ordering::Acquire) == MESSAGE_CAPABILITY_QUALIFIED
}

/// Whether message calls may proceed: the cached qualification, re-qualified
/// on demand from a fresh daemon advertisement when a transport failure
/// dropped it (Q01 round 5). The safety gate is unchanged — a fresh
/// advertisement genuinely lacking the capability fails closed with no
/// per-call RPC, and any re-qualification failure fails closed while
/// leaving the dirty mark so the next message call retries. Never restores
/// from the stale pre-failure value: only a fresh advertisement installs.
pub(crate) fn qualified_pointer_safe_message_parameters() -> bool {
    if pointer_safe_message_parameters() {
        return true;
    }
    if MESSAGE_CAPABILITY.load(Ordering::Acquire) != MESSAGE_CAPABILITY_DIRTY {
        // Genuine lack (or pre-probe): fail closed without network.
        // Unknown words fail closed too — never proceed unqualified.
        return false;
    }
    requalify_pointer_safe_message_parameters()
}

/// Re-qualify the message-parameter capability from a fresh daemon
/// advertisement after transport loss. Consumes the reconnect flag (fresh
/// channel/DNS via `ensure_client_connected`) before probing so the
/// advertisement comes from the recovered transport. Returns the freshly
/// installed qualification; any failure returns false with the dirty mark
/// left set (fail closed, retry on the next message call).
fn requalify_pointer_safe_message_parameters() -> bool {
    // Miri never has a daemon (no sockets): fail closed like `ensure_probed`.
    if cfg!(miri) {
        return false;
    }
    // Recover the transport first; without a channel there is no fresh
    // advertisement to consult. Best-effort failures fail closed here —
    // the message call below would surface the transport error anyway.
    if state::ensure_client_connected().is_err() {
        return false;
    }
    // Sample after reconnect: only an invalidation that lands after the
    // advertisement RPC starts supersedes this reply.
    let pre_rpc_epoch = sample_message_capability_epoch();
    let probe = state::runtime().block_on(async {
        // Same clone-before-RPC shape as `probe_backend`: the guard is
        // dropped before the await so a slow probe never serializes
        // unrelated calls behind the client mutex.
        let mut client = state::client().lock().await.clone();
        client.get_backend_interfaces().await
    });
    match probe {
        Ok(probe) => {
            // A reply superseded by an invalidation is rejected: the
            // newer dirty mark stays set and the next message call
            // retries from a fresher advertisement.
            if install_pointer_safe_message_parameters(
                probe.pointer_safe_message_parameters,
                pre_rpc_epoch,
            ) {
                probe.pointer_safe_message_parameters
            } else {
                false
            }
        }
        Err(_) => false,
    }
}

/// Epoch sampled immediately before a probe-reply RPC; the reply
/// installs only if no invalidation landed after the sample.
fn sample_message_capability_epoch() -> u64 {
    MESSAGE_CAPABILITY_EPOCH.load(Ordering::Acquire)
}

fn record_pointer_safe_message_parameters(advertised: bool) {
    let _writes = MESSAGE_CAPABILITY_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // A fresh advertisement is authoritative either way: an installed
    // qualification needs no re-validation, and a genuine lack fails
    // closed without a per-call re-probe until the next transport loss.
    // Single atomic store: publication can never tear against a
    // concurrent invalidation into cap=false/dirty=false.
    MESSAGE_CAPABILITY.store(
        if advertised { MESSAGE_CAPABILITY_QUALIFIED } else { MESSAGE_CAPABILITY_ABSENT },
        Ordering::Release,
    );
}

/// Install a probe reply sampled at `pre_rpc_epoch`; rejects the reply
/// (returns false, newer dirty mark preserved) when an invalidation
/// landed after the sample, so a superseded reply never erases it. A
/// rejection leaves recovery to the next message call, which retries
/// from a fresher advertisement.
fn install_pointer_safe_message_parameters(advertised: bool, pre_rpc_epoch: u64) -> bool {
    let _writes = MESSAGE_CAPABILITY_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if MESSAGE_CAPABILITY_EPOCH.load(Ordering::Acquire) != pre_rpc_epoch {
        return false;
    }
    MESSAGE_CAPABILITY.store(
        if advertised { MESSAGE_CAPABILITY_QUALIFIED } else { MESSAGE_CAPABILITY_ABSENT },
        Ordering::Release,
    );
    true
}

fn clear_pointer_safe_message_parameters() {
    let _writes = MESSAGE_CAPABILITY_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // A cleared qualification must be re-qualified from a fresh
    // advertisement before message calls may proceed — never reused.
    // The epoch bump supersedes any probe reply sampled before it.
    MESSAGE_CAPABILITY_EPOCH.fetch_add(1, Ordering::Release);
    MESSAGE_CAPABILITY.store(MESSAGE_CAPABILITY_DIRTY, Ordering::Release);
}

pub(crate) fn invalidate_pointer_safe_message_parameters() {
    clear_pointer_safe_message_parameters();
}

/// Test-only simulation of a daemon whose fresh advertisement genuinely
/// lacks the capability (Q01 round 5): the gate fails closed with no
/// re-qualification RPC, exactly like a post-probe `false` install.
/// Production code must never call this — genuine lack arrives via
/// discovery in `probe_backend`.
#[cfg(test)]
pub(crate) fn revoke_pointer_safe_message_parameters_for_tests() {
    record_pointer_safe_message_parameters(false);
}

/// Test-only snapshot of the cached pair as `(capability, dirty)`
/// (Q01 round 6): the race regression below pins that a
/// publication/invalidation race never settles on — or observes —
/// the torn `(false, false)` pair. Pure observer; production logic
/// untouched.
#[cfg(test)]
fn capability_snapshot_for_tests() -> (bool, bool) {
    match MESSAGE_CAPABILITY.load(Ordering::Acquire) {
        MESSAGE_CAPABILITY_QUALIFIED => (true, false),
        MESSAGE_CAPABILITY_DIRTY => (false, true),
        _ => (false, false),
    }
}

/// Snapshot of the daemon-advertised `mechanism_parameter_transport_version`
/// discovery capability (R5/F1; S2 §3 monotonic capabilities): the discovery
/// value, or 0 when absent/pre-probe (legacy encoding). Message-parameter
/// readers gate v1-opaque emission on this (R5); R10 extends this read with
/// the cfg-gated test override (no API break); R11/R23 consume it.
pub fn mechanism_parameter_transport_version() -> u32 {
    // R10: the test-only override forces v1 under the custom cfg ONLY (a
    // `false` stub without it — production behavior unchanged).
    if test_mechanism_params_v1_override_enabled() {
        return 1;
    }
    MECHANISM_PARAMETER_TRANSPORT_VERSION.load(Ordering::Acquire)
}

/// Resolve the advertised transport capability to the snapshot value
/// (pure policy, unit tested): the discovery value, or 0 when the daemon
/// predates the advertisement (legacy encoding).
fn resolve_mechanism_parameter_transport_version(advertised: Option<u32>) -> u32 {
    advertised.unwrap_or(0)
}

fn record_mechanism_parameter_transport_version(advertised: Option<u32>) {
    MECHANISM_PARAMETER_TRANSPORT_VERSION
        .store(resolve_mechanism_parameter_transport_version(advertised), Ordering::Release);
}

fn clear_mechanism_parameter_transport_version() {
    record_mechanism_parameter_transport_version(None);
}

/// Test-only injection for the transport-version snapshot (R5/F1): the
/// capability normally arrives via discovery in `probe_backend` (v1 since
/// the R23 advertisement); tests inject it only to simulate an old daemon's
/// absent advertisement. Production code must never call this.
#[cfg(test)]
pub(crate) fn set_mechanism_parameter_transport_version_for_tests(version: u32) {
    MECHANISM_PARAMETER_TRANSPORT_VERSION.store(version, Ordering::Release);
}

/// Snapshot of the daemon-advertised `backend_mechanism_abi` discovery
/// value (Q04/AP-01; S2 §3): the backend's native v1 ABI, or `None` when
/// no probe has established one (legacy daemon, unknown value, or an
/// advertisement that failed coherence validation). Struct-prefix readers
/// fail closed on `None`.
pub fn backend_mechanism_abi() -> Option<ParamAbi> {
    match BACKEND_MECHANISM_ABI.load(Ordering::Acquire) {
        1 => Some(ParamAbi::Lp64NativeLe),
        2 => Some(ParamAbi::Ilp32NativeLe),
        3 => Some(ParamAbi::Llp64Packed1Le),
        4 => Some(ParamAbi::Ilp32Packed1Le),
        _ => None,
    }
}

/// Resolve the advertised tag-10 ABI against the RESOLVED probe width
/// and the advertised byte order (pure policy, unit tested).
///
/// - Absent stays unknown (`None`): legacy daemons and underivable
///   backends fail closed for struct prefixes downstream.
/// - A recognized ABI whose ulong width differs from the resolved width
///   (including the D9 fallback width — the client cannot see the
///   fallback, so this re-check is load-bearing) stays unknown rather
///   than trust either side.
/// - A big-endian order stays unknown: every v1 ABI is little-endian.
///   (On LE hosts a BE order already fails the whole probe upstream in
///   [`resolve_backend_ulong_size`]; this arm covers BE hosts and
///   defense in depth.)
/// - Otherwise the ABI installs verbatim — packing included, never
///   re-derived from the width.
pub(crate) fn resolve_backend_mechanism_abi(
    advertised: Option<ParamAbi>,
    width: usize,
    order: Option<u32>,
) -> Option<ParamAbi> {
    let abi = advertised?;
    if abi.ulong_size() != width {
        return None;
    }
    match order {
        None | Some(1) => Some(abi),
        _ => None,
    }
}

/// Record the resolved tag-10 ABI snapshot. Call with the probe's
/// validated ABI, resolved width, and advertised order, under
/// [`PROBE_INSTALL_LOCK`] (see `probe_backend`).
fn record_backend_mechanism_abi(advertised: Option<ParamAbi>, width: usize, order: Option<u32>) {
    let resolved = resolve_backend_mechanism_abi(advertised, width, order);
    if advertised.is_some() && resolved.is_none() {
        tracing::warn!(
            "daemon backend_mechanism_abi contradicts its width/order advertisement; \
             treating the backend ABI as unknown (struct prefixes fail closed)"
        );
    }
    BACKEND_MECHANISM_ABI.store(resolved.map_or(0, |abi| abi as u32), Ordering::Release);
}

fn clear_backend_mechanism_abi() {
    BACKEND_MECHANISM_ABI.store(0, Ordering::Release);
}

/// Test-only injection for the backend-ABI snapshot (Q04): the value
/// normally arrives via discovery in `probe_backend`; tests inject it
/// only to drive the production reader without a daemon. Production code
/// must never call this.
#[cfg(test)]
pub(crate) fn set_backend_mechanism_abi_for_tests(abi: Option<ParamAbi>) {
    BACKEND_MECHANISM_ABI.store(abi.map_or(0, |abi| abi as u32), Ordering::Release);
}

// ---------------------------------------------------------------------------
// R10 test-only v1-enable override (S2 §11 Phase 2)
// ---------------------------------------------------------------------------
//
// Custom build cfg `pkcs11_proxy_test_mechanism_params_v1`, ABSENT from
// normal builds: enable it ONLY via
// `RUSTFLAGS="--cfg pkcs11_proxy_test_mechanism_params_v1"` with a SEPARATE
// target dir (`CARGO_TARGET_DIR=/tmp/tgt-v1test`) so override artifacts
// never share fingerprints with normal builds. NO public Cargo feature:
// without the cfg this section compiles to stubs and the env name/value
// strings below are absent from the binary (pinned by the R10 step-7 tests
// + the artifact-absence check).
//
// Under the cfg ONLY, the exact-value env
// `PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1=enable-v1-test-only` forces the
// transport snapshot to v1; missing/invalid fails closed to legacy.
// Sibling read sites (same contract, own copies — no public API): the
// daemon advertisement (`server/.../interface_caps.rs`) and the daemon
// startup marker (`server/src/main.rs`).

/// Env var arming the test-only v1 override; cfg-gated so normal binaries
/// carry neither this name nor the enable value.
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
pub(crate) const R10_OVERRIDE_ENV_VAR: &str = "PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1";
/// The single accepted override value; cfg-gated (see above).
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
pub(crate) const R10_OVERRIDE_ENABLE_VALUE: &str = "enable-v1-test-only";

/// Pure exact-value check (unit tested under the cfg): only the exact
/// enable value arms the override — anything else fails closed.
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
fn is_override_enable_value(value: Option<&std::ffi::OsStr>) -> bool {
    value == Some(std::ffi::OsStr::new(R10_OVERRIDE_ENABLE_VALUE))
}

/// Whether the test-only v1 override is armed: the custom cfg compiled it
/// in AND the env carries the exact enable value. Without the cfg this is
/// a `false` stub (no env read, no strings in the binary).
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
pub(crate) fn test_mechanism_params_v1_override_enabled() -> bool {
    is_override_enable_value(std::env::var_os(R10_OVERRIDE_ENV_VAR).as_deref())
}
/// R10 override predicate without the cfg: hard `false` (step 7 — the env
/// is inert in normal builds).
#[cfg(not(pkcs11_proxy_test_mechanism_params_v1))]
pub(crate) fn test_mechanism_params_v1_override_enabled() -> bool {
    false
}

/// Conspicuous override marker for the shim log at `C_Initialize` (R10 step
/// 4): a WARN naming the armed state. Under the cfg a test binary NEVER
/// starts silently — armed forces v1, inactive runs legacy. Without the cfg
/// this is an empty stub.
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
pub(crate) fn log_test_mechanism_params_v1_override_marker() {
    if test_mechanism_params_v1_override_enabled() {
        tracing::warn!(
            "TEST-ONLY OVERRIDE ARMED (R10): {R10_OVERRIDE_ENV_VAR}={R10_OVERRIDE_ENABLE_VALUE} \
             forces mechanism-parameter transport v1; never ship this build"
        );
    } else {
        tracing::warn!(
            "TEST-ONLY OVERRIDE BUILD (R10): custom cfg \
             pkcs11_proxy_test_mechanism_params_v1 without the exact-value env - running legacy; \
             never ship this build"
        );
    }
}
/// R10 marker without the cfg: no code, no log line.
#[cfg(not(pkcs11_proxy_test_mechanism_params_v1))]
pub(crate) fn log_test_mechanism_params_v1_override_marker() {}

/// The backend's `CK_ULONG` width in bytes for the value bridge (ADR-0011).
///
/// Returns the daemon-advertised width, or 8 (LP64) when talking to a daemon
/// that predates the D2 advertisement (D9 graceful fallback — correct for every
/// supported x86_64 Linux server). Compare against the shim's own
/// `size_of::<CK_ULONG>()`: the bridge engages only when they differ.
// Used by attribute-value and template-input width conversion (ADR-0011).
#[allow(dead_code)]
pub fn backend_ulong_size() -> usize {
    match BACKEND_ULONG_SIZE.load(Ordering::Relaxed) {
        0 => 8,
        n => n,
    }
}

/// The backend's native `sizeof(CK_ATTRIBUTE)` — the stride of nested
/// `CKA_*_TEMPLATE` byte lengths on the wire (ADR-0011 D2 extension).
///
/// Falls back to `3 * backend_ulong_size()` (correct for LP64/ILP32 Unix
/// layouts) when the daemon predates the advertisement; an LLP64 backend's
/// packed stride (16) requires the advertisement.
pub fn backend_attribute_stride() -> usize {
    match BACKEND_ATTRIBUTE_STRIDE.load(Ordering::Relaxed) {
        0 => 3 * backend_ulong_size(),
        n => n,
    }
}

/// Resolve the advertised `CK_ATTRIBUTE` stride (pure policy, unit tested).
///
/// Absent => `3 * width` fallback. Advertised values are sanity-bounded:
/// a stride below 12 (the smallest real layout) or above 64 is hostile.
fn resolve_backend_attribute_stride(stride: Option<u32>, width: usize) -> Result<usize, String> {
    match stride {
        None => Ok(3 * width),
        Some(n @ 12..=64) => Ok(n as usize),
        Some(other) => Err(format!(
            "backend advertised an implausible CK_ATTRIBUTE stride {other} (expected 12..=64)"
        )),
    }
}

/// Resolve the backend `CK_ULONG` width to store from a daemon's advertised
/// `(size, byte_order)` (ADR-0011 D2/D6/D9) — pure, so the policy is unit
/// tested without touching the global state.
///
/// - D6: a byte-order mismatch is refused (`Err`) — the wire carries native
///   ulong bytes, so a mismatch would corrupt every multi-byte ulong. All
///   supported targets are little-endian. Out-of-contract orders (anything
///   but 1/2/absent) are likewise refused, never fallen through (W1-C7-08).
/// - D2: a valid advertised width (4 or 8) is used; any other value is hostile
///   and refused.
/// - D9: an absent width falls back to 8 (LP64) — correct for every supported
///   x86_64 Linux daemon. `Ok(None)` signals "fell back" so the caller can warn.
pub(crate) fn resolve_backend_ulong_size(
    size: Option<u32>,
    order: Option<u32>,
) -> Result<(usize, bool), String> {
    match order {
        Some(2) if cfg!(target_endian = "little") => {
            return Err("backend advertises big-endian CK_ULONG but this client is \
                        little-endian; refusing to avoid silent corruption (ADR-0011 D6)"
                .to_string());
        }
        Some(1) if cfg!(target_endian = "big") => {
            return Err("backend advertises little-endian CK_ULONG but this client is \
                        big-endian; refusing (ADR-0011 D6)"
                .to_string());
        }
        // Contract orders (host_abi.rs): 1 = little, 2 = big, absent =
        // unspecified (older daemon). Anything else is out of contract
        // and refused loudly instead of falling through (W1-C7-08).
        None | Some(1) | Some(2) => {}
        Some(other) => {
            return Err(format!(
                "backend advertised an invalid CK_ULONG byte order {other} \
                 (expected 1 (little-endian) or 2 (big-endian); ADR-0011 D6)"
            ));
        }
    }
    match size {
        Some(n @ (4 | 8)) => Ok((n as usize, false)),
        Some(other) => {
            Err(format!("backend advertised an invalid CK_ULONG size {other} (expected 4 or 8)"))
        }
        None => Ok((8, true)),
    }
}

/// Record the backend's advertised ABI (ADR-0011 D2/D6): `CK_ULONG`
/// width/byte order and the `CK_ATTRIBUTE` stride. Returns the resolved
/// width so the caller can coherently resolve the tag-10 snapshot
/// against it (Q04).
fn record_backend_abi(
    size: Option<u32>,
    order: Option<u32>,
    stride: Option<u32>,
) -> Result<usize, String> {
    let (width, fell_back) = resolve_backend_ulong_size(size, order)?;
    let stride = resolve_backend_attribute_stride(stride, width)?;
    BACKEND_ULONG_SIZE.store(width, Ordering::Relaxed);
    BACKEND_ATTRIBUTE_STRIDE.store(stride, Ordering::Relaxed);
    if fell_back && std::mem::size_of::<CK_ULONG>() != 8 {
        tracing::warn!(
            "daemon does not advertise its backend CK_ULONG width; assuming 8 bytes \
             (ADR-0011 D9). This narrow client cannot verify the backend width — \
             upgrade the daemon to advertise it."
        );
    }
    Ok(width)
}

/// Null-terminated name used for all interface entries.
const IFACE_NAME_PKCS11: &[u8] = b"PKCS 11\0";

// ---------------------------------------------------------------------------
// Building unpatched function lists (delegates to existing macros)
// ---------------------------------------------------------------------------

fn build_base_function_list() -> CK_FUNCTION_LIST {
    build_function_list!(CK_FUNCTION_LIST, CK_VERSION { major: 2, minor: 40 })
}

fn build_base_function_list_3_0() -> CK_FUNCTION_LIST_3_0 {
    build_function_list_3_x!(CK_FUNCTION_LIST_3_0, CK_VERSION { major: 3, minor: 0 })
}

fn build_base_function_list_3_2() -> CK_FUNCTION_LIST_3_2 {
    build_function_list_3_x!(
        CK_FUNCTION_LIST_3_2,
        CK_VERSION { major: 3, minor: 2 },
        C_EncapsulateKey: Some(crate::dispatch::general::c_encapsulate_key),
        C_DecapsulateKey: Some(crate::dispatch::general::c_decapsulate_key),
        C_VerifySignatureInit: Some(crate::dispatch::general::c_verify_signature_init),
        C_VerifySignature: Some(crate::dispatch::general::c_verify_signature),
        C_VerifySignatureUpdate: Some(crate::dispatch::general::c_verify_signature_update),
        C_VerifySignatureFinal: Some(crate::dispatch::general::c_verify_signature_final),
        C_GetSessionValidationFlags: Some(crate::dispatch::general::c_get_session_validation_flags),
        C_AsyncComplete: Some(crate::dispatch::general::c_async_complete),
        C_AsyncGetID: Some(crate::dispatch::general::c_async_get_id),
        C_AsyncJoin: Some(crate::dispatch::general::c_async_join),
        C_WrapKeyAuthenticated: Some(crate::dispatch::general::c_wrap_key_authenticated),
        C_UnwrapKeyAuthenticated: Some(crate::dispatch::general::c_unwrap_key_authenticated),
    )
}

// ---------------------------------------------------------------------------
// Per-struct patching
// ---------------------------------------------------------------------------

/// Generate a function that patches NULL slots in a function list struct.
///
/// For each field name in the backend's `null_functions` list that matches
/// a field in the struct, the corresponding `Option<fn>` is set to `None`.
macro_rules! define_patch_fn {
    ($fn_name:ident, $struct_type:ty, [ $( $field:ident ),+ $(,)? ]) => {
        fn $fn_name(fl: &mut $struct_type, null_names: &[String]) {
            for name in null_names {
                match name.as_str() {
                    $(
                        stringify!($field) => { fl.$field = None; }
                    )+
                    _ => { /* unknown field — ignore */ }
                }
            }
        }
    };
}

define_patch_fn!(
    patch_function_list,
    CK_FUNCTION_LIST,
    [
        C_Initialize,
        C_Finalize,
        C_GetInfo,
        C_GetFunctionList,
        C_GetSlotList,
        C_GetSlotInfo,
        C_GetTokenInfo,
        C_GetMechanismList,
        C_GetMechanismInfo,
        C_InitToken,
        C_InitPIN,
        C_SetPIN,
        C_OpenSession,
        C_CloseSession,
        C_CloseAllSessions,
        C_GetSessionInfo,
        C_GetOperationState,
        C_SetOperationState,
        C_Login,
        C_Logout,
        C_CreateObject,
        C_CopyObject,
        C_DestroyObject,
        C_GetObjectSize,
        C_GetAttributeValue,
        C_SetAttributeValue,
        C_FindObjectsInit,
        C_FindObjects,
        C_FindObjectsFinal,
        C_EncryptInit,
        C_Encrypt,
        C_EncryptUpdate,
        C_EncryptFinal,
        C_DecryptInit,
        C_Decrypt,
        C_DecryptUpdate,
        C_DecryptFinal,
        C_DigestInit,
        C_Digest,
        C_DigestUpdate,
        C_DigestKey,
        C_DigestFinal,
        C_SignInit,
        C_Sign,
        C_SignUpdate,
        C_SignFinal,
        C_SignRecoverInit,
        C_SignRecover,
        C_VerifyInit,
        C_Verify,
        C_VerifyUpdate,
        C_VerifyFinal,
        C_VerifyRecoverInit,
        C_VerifyRecover,
        C_DigestEncryptUpdate,
        C_DecryptDigestUpdate,
        C_SignEncryptUpdate,
        C_DecryptVerifyUpdate,
        C_GenerateKey,
        C_GenerateKeyPair,
        C_WrapKey,
        C_UnwrapKey,
        C_DeriveKey,
        C_SeedRandom,
        C_GenerateRandom,
        C_GetFunctionStatus,
        C_CancelFunction,
        C_WaitForSlotEvent,
    ]
);

define_patch_fn!(
    patch_function_list_3_0,
    CK_FUNCTION_LIST_3_0,
    [
        // 2.40 fields
        C_Initialize,
        C_Finalize,
        C_GetInfo,
        C_GetFunctionList,
        C_GetSlotList,
        C_GetSlotInfo,
        C_GetTokenInfo,
        C_GetMechanismList,
        C_GetMechanismInfo,
        C_InitToken,
        C_InitPIN,
        C_SetPIN,
        C_OpenSession,
        C_CloseSession,
        C_CloseAllSessions,
        C_GetSessionInfo,
        C_GetOperationState,
        C_SetOperationState,
        C_Login,
        C_Logout,
        C_CreateObject,
        C_CopyObject,
        C_DestroyObject,
        C_GetObjectSize,
        C_GetAttributeValue,
        C_SetAttributeValue,
        C_FindObjectsInit,
        C_FindObjects,
        C_FindObjectsFinal,
        C_EncryptInit,
        C_Encrypt,
        C_EncryptUpdate,
        C_EncryptFinal,
        C_DecryptInit,
        C_Decrypt,
        C_DecryptUpdate,
        C_DecryptFinal,
        C_DigestInit,
        C_Digest,
        C_DigestUpdate,
        C_DigestKey,
        C_DigestFinal,
        C_SignInit,
        C_Sign,
        C_SignUpdate,
        C_SignFinal,
        C_SignRecoverInit,
        C_SignRecover,
        C_VerifyInit,
        C_Verify,
        C_VerifyUpdate,
        C_VerifyFinal,
        C_VerifyRecoverInit,
        C_VerifyRecover,
        C_DigestEncryptUpdate,
        C_DecryptDigestUpdate,
        C_SignEncryptUpdate,
        C_DecryptVerifyUpdate,
        C_GenerateKey,
        C_GenerateKeyPair,
        C_WrapKey,
        C_UnwrapKey,
        C_DeriveKey,
        C_SeedRandom,
        C_GenerateRandom,
        C_GetFunctionStatus,
        C_CancelFunction,
        C_WaitForSlotEvent,
        // 3.0 extras
        C_GetInterfaceList,
        C_GetInterface,
        C_LoginUser,
        C_SessionCancel,
        C_MessageEncryptInit,
        C_EncryptMessage,
        C_EncryptMessageBegin,
        C_EncryptMessageNext,
        C_MessageEncryptFinal,
        C_MessageDecryptInit,
        C_DecryptMessage,
        C_DecryptMessageBegin,
        C_DecryptMessageNext,
        C_MessageDecryptFinal,
        C_MessageSignInit,
        C_SignMessage,
        C_SignMessageBegin,
        C_SignMessageNext,
        C_MessageSignFinal,
        C_MessageVerifyInit,
        C_VerifyMessage,
        C_VerifyMessageBegin,
        C_VerifyMessageNext,
        C_MessageVerifyFinal,
    ]
);

define_patch_fn!(
    patch_function_list_3_2,
    CK_FUNCTION_LIST_3_2,
    [
        // 2.40 fields
        C_Initialize,
        C_Finalize,
        C_GetInfo,
        C_GetFunctionList,
        C_GetSlotList,
        C_GetSlotInfo,
        C_GetTokenInfo,
        C_GetMechanismList,
        C_GetMechanismInfo,
        C_InitToken,
        C_InitPIN,
        C_SetPIN,
        C_OpenSession,
        C_CloseSession,
        C_CloseAllSessions,
        C_GetSessionInfo,
        C_GetOperationState,
        C_SetOperationState,
        C_Login,
        C_Logout,
        C_CreateObject,
        C_CopyObject,
        C_DestroyObject,
        C_GetObjectSize,
        C_GetAttributeValue,
        C_SetAttributeValue,
        C_FindObjectsInit,
        C_FindObjects,
        C_FindObjectsFinal,
        C_EncryptInit,
        C_Encrypt,
        C_EncryptUpdate,
        C_EncryptFinal,
        C_DecryptInit,
        C_Decrypt,
        C_DecryptUpdate,
        C_DecryptFinal,
        C_DigestInit,
        C_Digest,
        C_DigestUpdate,
        C_DigestKey,
        C_DigestFinal,
        C_SignInit,
        C_Sign,
        C_SignUpdate,
        C_SignFinal,
        C_SignRecoverInit,
        C_SignRecover,
        C_VerifyInit,
        C_Verify,
        C_VerifyUpdate,
        C_VerifyFinal,
        C_VerifyRecoverInit,
        C_VerifyRecover,
        C_DigestEncryptUpdate,
        C_DecryptDigestUpdate,
        C_SignEncryptUpdate,
        C_DecryptVerifyUpdate,
        C_GenerateKey,
        C_GenerateKeyPair,
        C_WrapKey,
        C_UnwrapKey,
        C_DeriveKey,
        C_SeedRandom,
        C_GenerateRandom,
        C_GetFunctionStatus,
        C_CancelFunction,
        C_WaitForSlotEvent,
        // 3.0 extras
        C_GetInterfaceList,
        C_GetInterface,
        C_LoginUser,
        C_SessionCancel,
        C_MessageEncryptInit,
        C_EncryptMessage,
        C_EncryptMessageBegin,
        C_EncryptMessageNext,
        C_MessageEncryptFinal,
        C_MessageDecryptInit,
        C_DecryptMessage,
        C_DecryptMessageBegin,
        C_DecryptMessageNext,
        C_MessageDecryptFinal,
        C_MessageSignInit,
        C_SignMessage,
        C_SignMessageBegin,
        C_SignMessageNext,
        C_MessageSignFinal,
        C_MessageVerifyInit,
        C_VerifyMessage,
        C_VerifyMessageBegin,
        C_VerifyMessageNext,
        C_MessageVerifyFinal,
        // 3.2 extras
        C_EncapsulateKey,
        C_DecapsulateKey,
        C_VerifySignatureInit,
        C_VerifySignature,
        C_VerifySignatureUpdate,
        C_VerifySignatureFinal,
        C_GetSessionValidationFlags,
        C_AsyncComplete,
        C_AsyncGetID,
        C_AsyncJoin,
        C_WrapKeyAuthenticated,
        C_UnwrapKeyAuthenticated,
    ]
);

// ---------------------------------------------------------------------------
// Patched function list builders
// ---------------------------------------------------------------------------

/// Build a patched v2.40 function list given a set of null function names.
fn build_patched_function_list(null_names: &[String]) -> CK_FUNCTION_LIST {
    let mut fl = build_base_function_list();
    patch_function_list(&mut fl, null_names);
    fl
}

/// Build a patched v3.0 function list given a set of null function names.
fn build_patched_function_list_3_0(null_names: &[String]) -> CK_FUNCTION_LIST_3_0 {
    let mut fl = build_base_function_list_3_0();
    patch_function_list_3_0(&mut fl, null_names);
    fl
}

fn build_base_function_list_3_1() -> CK_FUNCTION_LIST_3_0 {
    build_function_list_3_x!(CK_FUNCTION_LIST_3_0, CK_VERSION { major: 3, minor: 1 })
}

/// Build a patched v3.1 function list given a set of null function names.
/// Same layout and patch table as 3.0; only the version stamp differs.
fn build_patched_function_list_3_1(null_names: &[String]) -> CK_FUNCTION_LIST_3_0 {
    let mut fl = build_base_function_list_3_1();
    patch_function_list_3_0(&mut fl, null_names);
    fl
}

/// Build a patched v3.2 function list given a set of null function names.
fn build_patched_function_list_3_2(null_names: &[String]) -> CK_FUNCTION_LIST_3_2 {
    let mut fl = build_base_function_list_3_2();
    patch_function_list_3_2(&mut fl, null_names);
    fl
}

// ---------------------------------------------------------------------------
// Backend probe
// ---------------------------------------------------------------------------

/// Why a probe failed — the two classes propagate differently.
///
/// A transient failure (transport, daemon restart) keeps the previous
/// state and is retried later. An ABI refusal (D6 byte-order mismatch,
/// hostile advertisement) is a hard incompatibility: every ulong byte
/// the daemon would send is unparseable, so `C_Initialize` must fail.
pub(crate) enum ProbeFailure {
    Transient(String),
    AbiMismatch(String),
}

impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(e) => write!(f, "{e}"),
            Self::AbiMismatch(e) => write!(f, "incompatible backend ABI: {e}"),
        }
    }
}

/// Contact the backend and build an `InterfaceState` with patched function
/// lists reflecting the backend's capabilities. Also pulls the server's
/// mechanism registry payload (when provided) and atomically swaps the
/// shim's in-memory registry to match.
///
/// The caller must hold [`PROBE_INSTALL_LOCK`]: the probe has global
/// side effects (backend-ABI recording, registry install) that must not
/// interleave with another probe's install (W1-C7-10). The guard
/// parameter enforces that at compile time.
fn probe_backend(_install: &std::sync::MutexGuard<'_, ()>) -> Result<InterfaceState, ProbeFailure> {
    // W1-C7-01: pre-init probes share one failed dial outcome. A failed dial
    // series (~21 s at default attempts/backoff) is cached in state; later
    // pre-init probes to the same endpoint fail fast instead of re-dialing.
    // C_Initialize always dials: it sets INITIALIZED before connecting, so
    // this gate never engages there (nor in post-init reprobes), and any
    // successful connect clears the cache.
    if !state::is_initialized() && state::pre_init_connect_failed() {
        return Err(ProbeFailure::Transient(
            "connect failed (cached pre-init dial outcome; C_Initialize retries)".to_string(),
        ));
    }
    // Ensure the gRPC channel is up (returns Err(CkRv) on failure).
    state::ensure_client_connected()
        .map_err(|e| ProbeFailure::Transient(format!("connect failed: {e:?}")))?;

    let rt = state::runtime();
    let probe = rt
        .block_on(async {
            // T11: clone the shared client under the mutex and release
            // the guard BEFORE the RPC (same shape as `with_client!`):
            // a slow probe response must not serialize unrelated
            // initialized calls behind the client mutex. Install
            // serialization still comes from `PROBE_INSTALL_LOCK`
            // (held by the caller, not this mutex).
            let mut client = {
                let guard = state::client().lock().await;
                guard.clone()
            };
            client.get_backend_interfaces().await
        })
        .map_err(|e| ProbeFailure::Transient(e.to_string()))?;

    // Record the backend CK_ULONG width/byte order for the value bridge
    // (ADR-0011 D2/D6) before anything else uses it. A refusal here is
    // FATAL: the wire representation itself is incompatible.
    let width = record_backend_abi(
        probe.backend_ulong_size,
        probe.backend_byte_order,
        probe.backend_attribute_stride,
    )
    .map_err(ProbeFailure::AbiMismatch)?;

    // Record the daemon-advertised tag-10 mechanism ABI (Q04/AP-01):
    // resolved against the width above, so the width/ABI snapshot is
    // always coherent. An unknown/conflicting ABI installs as unknown
    // (fail-closed for struct prefixes downstream), never fatal — typed
    // and byte-buffer paths must keep working against such daemons.
    record_backend_mechanism_abi(probe.backend_mechanism_abi, width, probe.backend_byte_order);

    // Record the daemon-advertised mechanism-parameter transport capability
    // (R5/F1): discovery value, or 0 when the daemon predates the field.
    record_mechanism_parameter_transport_version(probe.mechanism_parameter_transport_version);

    maybe_install_server_registry(probe.mechanism_registry.as_ref());

    Ok(build_interface_state(&probe.interfaces, probe.pointer_safe_message_parameters))
}

/// Build the cached interface state from one probe response. Pure over the
/// reported [`BackendInterface`] entries so the version mapping is unit
/// tested without a daemon.
///
/// Catalog order is ascending by version; entries exist only for versions
/// the backend actually reported — a 3.1 report yields a {3,1} entry and no
/// {3,0} alias (W1-L5-01).
fn build_interface_state(
    interfaces: &[BackendInterface],
    pointer_safe_message_parameters: bool,
) -> InterfaceState {
    // Index null-function lists by (major, minor).
    let mut null_map = std::collections::HashMap::<(u8, u8), Vec<String>>::new();
    for iface in interfaces {
        null_map.insert((iface.version_major, iface.version_minor), iface.null_functions.clone());
    }

    let empty = Vec::new();
    let nulls_2_40 = null_map.get(&(2, 40)).unwrap_or(&empty);
    let nulls_3_0 = null_map.get(&(3, 0)).unwrap_or(&empty);
    let nulls_3_1 = null_map.get(&(3, 1)).unwrap_or(&empty);
    let nulls_3_2 = null_map.get(&(3, 2)).unwrap_or(&empty);

    // Determine which interfaces the backend reported.
    let has_3_0 = null_map.contains_key(&(3, 0));
    let has_3_1 = null_map.contains_key(&(3, 1));
    let has_3_2 = null_map.contains_key(&(3, 2));
    // Always include v2.40 — every PKCS#11 module has it.
    let count: CK_ULONG =
        1 + if has_3_0 { 1 } else { 0 } + if has_3_1 { 1 } else { 0 } + if has_3_2 { 1 } else { 0 };

    let fl_2_40 = build_patched_function_list(nulls_2_40);
    let fl_3_0 = build_patched_function_list_3_0(nulls_3_0);
    let fl_3_1 = build_patched_function_list_3_1(nulls_3_1);
    let fl_3_2 = build_patched_function_list_3_2(nulls_3_2);

    // Build a placeholder catalog — pointers will be fixed up after the
    // state is stored in the RwLock (they must point into the RwLock's
    // allocation).  We use null pointers here as sentinels.
    let catalog = [
        CK_INTERFACE {
            pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
            pFunctionList: std::ptr::null_mut(),
            flags: 0,
        },
        CK_INTERFACE {
            pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
            pFunctionList: std::ptr::null_mut(),
            flags: 0,
        },
        CK_INTERFACE {
            pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
            pFunctionList: std::ptr::null_mut(),
            flags: 0,
        },
        CK_INTERFACE {
            pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
            pFunctionList: std::ptr::null_mut(),
            flags: 0,
        },
    ];

    InterfaceState {
        fl_2_40,
        fl_3_0,
        fl_3_1,
        fl_3_2,
        catalog,
        count,
        has_3_0,
        has_3_1,
        has_3_2,
        pointer_safe_message_parameters,
    }
}

/// Finish a leaked `InterfaceState` in place: zero the padding of its function
/// lists, and point the catalog's `pFunctionList` entries at them, so pointers returned to PKCS#11 callers remain stable.
fn fixup_catalog(st: &mut InterfaceState) {
    use crate::function_list::zero_version_padding;
    zero_version_padding(&mut st.fl_2_40);
    zero_version_padding(&mut st.fl_3_0);
    zero_version_padding(&mut st.fl_3_1);
    zero_version_padding(&mut st.fl_3_2);

    // Entry 0: always v2.40.
    st.catalog[0].pFunctionList = &st.fl_2_40 as *const CK_FUNCTION_LIST as *mut std::ffi::c_void;
    // Remaining entries: use the flags to determine which interfaces are present,
    // not just the count (e.g. BouncyHSM has 3.2 but no 3.0).
    let mut idx = 1usize;
    if st.has_3_0 {
        st.catalog[idx].pFunctionList =
            &st.fl_3_0 as *const CK_FUNCTION_LIST_3_0 as *mut std::ffi::c_void;
        idx += 1;
    }
    if st.has_3_1 {
        st.catalog[idx].pFunctionList =
            &st.fl_3_1 as *const CK_FUNCTION_LIST_3_0 as *mut std::ffi::c_void;
        idx += 1;
    }
    if st.has_3_2 {
        st.catalog[idx].pFunctionList =
            &st.fl_3_2 as *const CK_FUNCTION_LIST_3_2 as *mut std::ffi::c_void;
        idx += 1;
    }
    debug_assert_eq!(idx as CK_ULONG, st.count, "catalog entries must match count");
}

/// Whether the server-published registry is disabled via
/// `PKCS11_PROXY_DISABLE_SERVER_REGISTRY` (W1-L8-19).
///
/// Canonical value parsing (the operator runbook defers to this doc):
/// unset keeps the default (install the server payload). An explicit falsy
/// value (`0`, `false`, `no`, `off`, case-insensitive) re-enables the
/// install so operators can flip the flag off without unsetting it. Any
/// other set value — including `1`, `true`, the empty string, unrecognized
/// text, and non-UTF8 bytes — keeps the legacy presence-means-disabled
/// behavior. That fail-legacy choice is deliberate: a value the parser
/// cannot understand must not silently re-enable the install.
pub(crate) fn server_registry_disabled() -> bool {
    match std::env::var_os("PKCS11_PROXY_DISABLE_SERVER_REGISTRY") {
        None => false,
        Some(value) => match value.to_str() {
            Some(text) => {
                !matches!(text.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off")
            }
            // Non-UTF8 value: fail-legacy, per the doc comment above.
            None => true,
        },
    }
}

/// Install the server-published registry whenever the daemon includes
/// one. Older daemons predate the field — in that case we keep whatever
/// the shim's embedded-default fallback already installed (see
/// init_general.rs). `PKCS11_PROXY_DISABLE_SERVER_REGISTRY` (test/debug
/// use, see AGENTS.md) forces the fallback path even when the daemon
/// publishes a registry; see [`server_registry_disabled`] for the
/// value parsing (explicit `0`/`false` re-enables).
pub(crate) fn maybe_install_server_registry(
    payload: Option<&pkcs11_proxy_ng_proto::MechanismRegistryPayload>,
) {
    if !server_registry_disabled() {
        if let Some(payload) = payload {
            // W1-C8-10: a duplicate-ID payload is malformed; keep the
            // previously installed registry instead of installing a
            // last-wins corruption, and say so loudly.
            let registry = match MechanismRegistry::try_from(payload) {
                Ok(registry) => registry,
                Err(duplicate) => {
                    tracing::error!(
                        "{duplicate}; ignoring server-published registry, keeping previous"
                    );
                    return;
                }
            };
            let new_revision = registry.revision().to_string();
            log_registry_change(&new_revision);
            state::replace_mechanism_registry(registry);
        }
    } else {
        tracing::debug!(
            "PKCS11_PROXY_DISABLE_SERVER_REGISTRY set; ignoring server-published registry"
        );
    }
}

/// Reset the revision tracker so drift tests start from a known state.
/// Test-only; production resets happen in `clear_cache` (W1-C7-11).
#[cfg(test)]
pub(crate) fn reset_registry_revision_for_test() {
    *LAST_REGISTRY_REVISION.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Record the latest registry revision and emit a log line. A change
/// across probes is normal after a daemon SIGHUP reload; an unexpected
/// flap (different revisions in quick succession against a supposedly
/// stable daemon) suggests HA daemon replicas serving inconsistent
/// `mechanism_params.toml` files, so it is escalated to WARN.
fn log_registry_change(new_revision: &str) {
    let mut guard = LAST_REGISTRY_REVISION.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_deref() {
        Some(prev) if prev == new_revision => {
            tracing::debug!(revision = %new_revision, "mechanism registry unchanged");
        }
        Some(prev) => {
            tracing::warn!(
                previous = %prev,
                current = %new_revision,
                "mechanism registry revision changed between probes — \
                 expected after a daemon SIGHUP or new daemon replica; \
                 if unintentional, check HA daemon mechanism_params.toml consistency"
            );
        }
        None => {
            tracing::info!(
                revision = %new_revision,
                "mechanism registry installed from server"
            );
        }
    }
    *guard = Some(new_revision.to_string());
}

fn leak_fixed_state(st: InterfaceState) -> &'static InterfaceState {
    let leaked = Box::leak(Box::new(st));
    fixup_catalog(leaked);
    leaked
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Ensure the backend has been probed at least once.
///
/// Returns `Ok(())` if the cache is already populated or if the probe
/// succeeds. Returns `Err(msg)` if the probe fails (e.g., no connection).
///
/// This is a no-op if the cache already has data.
pub fn ensure_probed() -> Result<(), String> {
    // Miri never has a daemon (no sockets): report daemon-down immediately
    // so pre-init entries use the static fallback lists, exactly the
    // documented unreachable-daemon behavior. Covered natively.
    if cfg!(miri) {
        return Err("miri: daemon probe skipped (no sockets)".to_string());
    }
    // W1-C7-10: serialize probe + install so two concurrent callers cannot
    // cross-pair one probe's ABI/registry with another's function lists.
    let install = PROBE_INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Fast path: already cached.
    {
        let guard = INTERFACE_STATE.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Ok(());
        }
    }
    // Slow path: probe and store.
    let pre_rpc_epoch = sample_message_capability_epoch();
    let st = probe_backend(&install).map_err(|e| e.to_string())?;
    let mut guard = INTERFACE_STATE.write().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(leak_fixed_state(st));
    }
    // A losing concurrent probe publishes the capability of the state that
    // actually won installation, never its own stale response. A reply
    // superseded by an invalidation is rejected instead: the newer dirty
    // mark stays set and the next message call re-qualifies.
    install_pointer_safe_message_parameters(
        guard.as_ref().is_some_and(|state| state.pointer_safe_message_parameters),
        pre_rpc_epoch,
    );
    Ok(())
}

/// Force a re-probe of the backend, replacing any cached state.
///
/// Called from `C_Initialize` after a successful server init so that the
/// function lists reflect the current backend.
pub fn reprobe() -> Result<(), String> {
    // W1-C7-10: same install lock as ensure_probed — a reprobe racing an
    // initial probe must not interleave side effects with the install.
    let install = PROBE_INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // A reprobe can be talking to a restarted or downgraded daemon. Do not let
    // a transient failure retain permission for stateful message operations.
    clear_pointer_safe_message_parameters();
    // Same fail-closed stance for the v1 encoding capability (R5/F1): a
    // transient probe failure must fall back to legacy emission, never
    // retain a stale v1 snapshot.
    clear_mechanism_parameter_transport_version();
    // Same fail-closed stance for the tag-10 ABI snapshot (Q04): a
    // transient probe failure must fail closed for struct prefixes, never
    // retain a stale backend ABI (the daemon may have restarted with a
    // different backend).
    clear_backend_mechanism_abi();
    // A re-probe always dials fresh: drop any cached pre-init failure (W1-C7-01).
    state::clear_pre_init_connect_failure();
    // Sample after the pre-clear: only an invalidation that lands after
    // this probe's RPC starts supersedes its reply.
    let pre_rpc_epoch = sample_message_capability_epoch();
    match probe_backend(&install) {
        Ok(st) => {
            let mut guard = INTERFACE_STATE.write().unwrap_or_else(|e| e.into_inner());
            *guard = Some(leak_fixed_state(st));
            install_pointer_safe_message_parameters(
                guard.as_ref().is_some_and(|state| state.pointer_safe_message_parameters),
                pre_rpc_epoch,
            );
            Ok(())
        }
        Err(ProbeFailure::Transient(e)) => {
            // BUG-001 contract: a transient probe failure must not fail
            // C_Initialize; the cached (or fallback) state stays in use.
            tracing::warn!("interface reprobe failed, keeping previous state: {e}");
            Ok(())
        }
        Err(fatal @ ProbeFailure::AbiMismatch(_)) => {
            tracing::error!("{fatal}; refusing to operate against this daemon (ADR-0011 D6)");
            Err(fatal.to_string())
        }
    }
}

/// Clear the cached state (called from `C_Finalize`).
///
/// After this, `ensure_probed()` will re-probe on the next call.
pub fn clear_cache() {
    // W1-C7-10: hold the install lock so a clear cannot interleave with a
    // concurrent probe's side effects or install.
    let _install = PROBE_INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_pointer_safe_message_parameters();
    // A cleared cache is a fresh lifetime: drop the re-qualification mark
    // with the qualification itself — the next C_Initialize re-probes.
    // The pre-clear's epoch bump already supersedes any probe reply
    // sampled before it.
    record_pointer_safe_message_parameters(false);
    // Cache-clear (e.g. C_Finalize) also drops the dial-failure cache (W1-C7-01).
    state::clear_pre_init_connect_failure();
    let mut guard = INTERFACE_STATE.write().unwrap_or_else(|e| e.into_inner());
    *guard = None;
    // Drop the advertised backend ABI so a fresh probe re-reads it (D2).
    BACKEND_ULONG_SIZE.store(0, Ordering::Relaxed);
    BACKEND_ATTRIBUTE_STRIDE.store(0, Ordering::Relaxed);
    // Drop the advertised transport capability likewise (R5/F1): a fresh
    // probe re-reads it, and pre-probe readers see legacy 0.
    clear_mechanism_parameter_transport_version();
    // Drop the tag-10 ABI snapshot likewise (Q04): a fresh probe
    // re-reads it, and pre-probe readers see unknown (fail-closed for
    // struct prefixes).
    clear_backend_mechanism_abi();
    // W1-C7-11: reset the revision tracker — the next Initialize may talk
    // to a different daemon, and that must log a fresh install INFO, not
    // a spurious drift WARN against the previous lifetime's revision.
    *LAST_REGISTRY_REVISION.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Return a pointer to the v2.40 function list.
///
/// If the probe cache is populated, returns the patched version.
/// Otherwise returns the static (all-non-null) version from the
/// existing `function_list` module.
pub fn get_function_list() -> *mut CK_FUNCTION_LIST {
    let guard = INTERFACE_STATE.read().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(st) => &st.fl_2_40 as *const CK_FUNCTION_LIST as *mut CK_FUNCTION_LIST,
        None => crate::function_list::get_function_list(),
    }
}

/// Return the number of interfaces in the catalog.
///
/// After a successful probe, reflects the backend's actual interface set.
/// Before probing, returns 3 (optimistic fallback).
///
/// W1-L5-03: the pre-probe answer is an intentional transient — the
/// optimistic [2.40, 3.0, 3.2] shape — because the backend's real set is
/// unknowable before first contact. The first successful probe replaces
/// it with the backend's actual shape, which may legitimately differ
/// (fewer entries, or a 3.1 entry with no 3.0 alias). Pinned by
/// `pre_probe_fallback_catalog_shape_is_pinned_transient`.
pub fn interface_count() -> CK_ULONG {
    let guard = INTERFACE_STATE.read().unwrap_or_else(|e| e.into_inner());
    catalog_len(guard.as_deref())
}

fn catalog_len(state: Option<&InterfaceState>) -> CK_ULONG {
    state.map_or(3, |st| st.count) // pre-probe fallback: optimistic
}

/// Copy the interface catalog into a caller-provided buffer.
///
/// If the probe cache is populated, uses the patched catalog.
/// Otherwise falls back to the static (all-non-null) catalog — the
/// W1-L5-03 optimistic transient; see [`interface_count`].
///
/// Returns the number of entries written.
///
/// # Safety
///
/// `buf` must be valid for writes of `buf_len` `CK_INTERFACE` entries.
/// A short buffer (`buf_len` below the catalog count) fails safe —
/// nothing is written and 0 is returned — as does a null `buf`
/// (W1-C7-12 in-callee hardening: direct misuse fails safe instead of
/// faulting). A non-null buffer smaller than the claimed `buf_len` is
/// still immediate undefined behavior; the caller must uphold it.
pub unsafe fn copy_catalog(buf: *mut CK_INTERFACE, buf_len: CK_ULONG) -> CK_ULONG {
    if buf.is_null() {
        return 0; // W1-C7-12: direct misuse fails safe, no caller guard needed
    }
    // One guard covers the length check and the copy: a concurrent
    // `clear_cache` or probe install must not swap in a longer catalog
    // between them.
    let guard = INTERFACE_STATE.read().unwrap_or_else(|e| e.into_inner());
    let n = catalog_len(guard.as_deref());
    if buf_len < n {
        return 0; // the caller re-reads the count and reports it
    }
    match guard.as_ref() {
        Some(st) => {
            for (i, entry) in st.catalog[..n as usize].iter().enumerate() {
                unsafe {
                    *buf.add(i) = *entry;
                }
            }
        }
        None => {
            // Fall back to static function lists.
            let static_catalog: [CK_INTERFACE; 3] = [
                CK_INTERFACE {
                    pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
                    pFunctionList: crate::function_list::get_function_list()
                        as *mut std::ffi::c_void,
                    flags: 0,
                },
                CK_INTERFACE {
                    pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
                    pFunctionList: crate::function_list_3_0::get_function_list_3_0()
                        as *mut std::ffi::c_void,
                    flags: 0,
                },
                CK_INTERFACE {
                    pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
                    pFunctionList: crate::function_list_3_2::get_function_list_3_2()
                        as *mut std::ffi::c_void,
                    flags: 0,
                },
            ];
            for (i, iface) in static_catalog.iter().enumerate() {
                unsafe {
                    *buf.add(i) = *iface;
                }
            }
        }
    }
    n
}

/// Find an interface by name and optional version.
///
/// Returns a pointer to the matching `CK_INTERFACE` (inside the probe
/// cache or a static fallback), or null if no match.
///
/// - `name` = `None` → return the default (highest-version) entry.
/// - `version` = `None` → match any version; highest wins.
pub fn find_interface(
    name: Option<&std::ffi::CStr>,
    version: Option<&CK_VERSION>,
    flags: CK_FLAGS,
) -> *mut CK_INTERFACE {
    let guard = INTERFACE_STATE.read().unwrap_or_else(|e| e.into_inner());

    match guard.as_ref() {
        Some(st) => {
            find_interface_in_catalog(&st.catalog[..st.count as usize], name, version, flags)
                .map(|p| p as *mut CK_INTERFACE)
                .unwrap_or(std::ptr::null_mut())
        }
        None => {
            // Fall back to static catalog.  We need a stable &'static
            // reference, so delegate to the OnceLock-based catalog in
            // the function_list modules.  Build a temporary stack catalog
            // from the static function lists.
            //
            // NOTE: We cannot return pointers into stack-local data.
            // Instead, use a static OnceLock for the fallback catalog.
            static FALLBACK_CATALOG: std::sync::OnceLock<FallbackCatalog> =
                std::sync::OnceLock::new();
            let fb = FALLBACK_CATALOG.get_or_init(|| {
                FallbackCatalog([
                    CK_INTERFACE {
                        pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
                        pFunctionList: crate::function_list::get_function_list()
                            as *mut std::ffi::c_void,
                        flags: 0,
                    },
                    CK_INTERFACE {
                        pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
                        pFunctionList: crate::function_list_3_0::get_function_list_3_0()
                            as *mut std::ffi::c_void,
                        flags: 0,
                    },
                    CK_INTERFACE {
                        pInterfaceName: IFACE_NAME_PKCS11.as_ptr() as *mut CK_CHAR,
                        pFunctionList: crate::function_list_3_2::get_function_list_3_2()
                            as *mut std::ffi::c_void,
                        flags: 0,
                    },
                ])
            });
            find_interface_in_catalog(&fb.0, name, version, flags)
                .map(|p| p as *mut CK_INTERFACE)
                .unwrap_or(std::ptr::null_mut())
        }
    }
}

/// Find the last catalog entry satisfying the optional name/version and flag subset.
fn find_interface_in_catalog(
    catalog: &[CK_INTERFACE],
    name: Option<&std::ffi::CStr>,
    version: Option<&CK_VERSION>,
    flags: CK_FLAGS,
) -> Option<*const CK_INTERFACE> {
    catalog.iter().enumerate().rev().find_map(|(index, iface)| {
        if iface.flags & flags != flags {
            return None;
        }
        if let Some(requested_name) = name {
            let iface_name = unsafe {
                std::ffi::CStr::from_ptr(iface.pInterfaceName as *const std::ffi::c_char)
            };
            if iface_name != requested_name {
                return None;
            }
        }
        if let Some(requested_version) = version {
            let function_list_version = unsafe { &*(iface.pFunctionList as *const CK_VERSION) };
            if function_list_version.major != requested_version.major
                || function_list_version.minor != requested_version.minor
            {
                return None;
            }
        }
        Some(&catalog[index] as *const CK_INTERFACE)
    })
}

/// Wrapper so we can store a `[CK_INTERFACE; 3]` in a `OnceLock` (the raw
/// pointers inside need Send + Sync).
struct FallbackCatalog([CK_INTERFACE; 3]);
unsafe impl Send for FallbackCatalog {}
unsafe impl Sync for FallbackCatalog {}

#[cfg(test)]
mod backend_abi_tests {
    use cryptoki_sys::{CK_INTERFACE, CK_VERSION};

    #[cfg(pkcs11_proxy_test_mechanism_params_v1)]
    use super::is_override_enable_value;
    #[cfg(not(pkcs11_proxy_test_mechanism_params_v1))]
    use super::test_mechanism_params_v1_override_enabled;
    use super::{
        BackendInterface, clear_pointer_safe_message_parameters, find_interface_in_catalog,
        pointer_safe_message_parameters, record_pointer_safe_message_parameters,
        resolve_backend_attribute_stride, resolve_backend_ulong_size,
        resolve_mechanism_parameter_transport_version,
    };

    fn iface(major: u8, minor: u8, nulls: Vec<String>) -> BackendInterface {
        BackendInterface { version_major: major, version_minor: minor, null_functions: nulls }
    }

    fn synthetic_catalog() -> [CK_INTERFACE; 2] {
        static NAME: &[u8] = b"PKCS 11\0";
        [
            CK_INTERFACE {
                pInterfaceName: NAME.as_ptr() as *mut _,
                pFunctionList: crate::function_list_3_0::get_function_list_3_0() as *mut _,
                flags: 0b0011,
            },
            CK_INTERFACE {
                pInterfaceName: NAME.as_ptr() as *mut _,
                pFunctionList: crate::function_list_3_2::get_function_list_3_2() as *mut _,
                flags: 0b0011,
            },
        ]
    }

    #[test]
    fn synthetic_interface_catalog_applies_flag_subset_to_all_selectors() {
        let catalog = synthetic_catalog();
        let name = c"PKCS 11";
        let version = CK_VERSION { major: 3, minor: 0 };

        for flags in [0, 0b0001, 0b0011] {
            assert!(find_interface_in_catalog(&catalog, Some(name), None, flags).is_some());
            assert!(find_interface_in_catalog(&catalog, None, None, flags).is_some());
            assert!(
                find_interface_in_catalog(&catalog, Some(name), Some(&version), flags).is_some()
            );
            assert!(find_interface_in_catalog(&catalog, None, Some(&version), flags).is_some());
        }
        for (name, version) in
            [(Some(name), None), (None, None), (Some(name), Some(&version)), (None, Some(&version))]
        {
            assert!(find_interface_in_catalog(&catalog, name, version, 0b0100).is_none());
        }
    }

    /// W1-L5-01: a BouncyHSM-class probe — backend offers 3.1 (and 3.2) but
    /// no literal 3.0 — must answer {3,1} with the real interface and {3,0}
    /// with NULL, exactly like the native module. No invented {3,0} alias.
    #[test]
    fn bouncyhsm_probe_answers_3_1_and_not_3_0() {
        let probe =
            vec![iface(2, 40, Vec::new()), iface(3, 1, Vec::new()), iface(3, 2, Vec::new())];
        let mut st = super::build_interface_state(&probe, false);
        super::fixup_catalog(&mut st);
        assert_eq!(st.count, 3);
        let catalog = &st.catalog[..st.count as usize];
        let name = c"PKCS 11";

        // {3,1} → the real interface, stamped 3.1.
        let v31 = CK_VERSION { major: 3, minor: 1 };
        let hit = find_interface_in_catalog(catalog, Some(name), Some(&v31), 0)
            .expect("{3,1} must resolve when the backend offers 3.1");
        let stamped = unsafe { *((&*hit).pFunctionList as *const CK_VERSION) };
        assert_eq!((stamped.major, stamped.minor), (3, 1));

        // {3,0} → honest NULL: the backend offers no literal 3.0.
        let v30 = CK_VERSION { major: 3, minor: 0 };
        assert!(
            find_interface_in_catalog(catalog, Some(name), Some(&v30), 0).is_none(),
            "no invented {{3,0}} alias for a 3.1-only backend"
        );

        // {3,2} still resolves, and the default (no version) is the highest.
        let v32 = CK_VERSION { major: 3, minor: 2 };
        assert!(find_interface_in_catalog(catalog, Some(name), Some(&v32), 0).is_some());
        let default = find_interface_in_catalog(catalog, Some(name), None, 0)
            .expect("default interface must resolve");
        let default_stamped = unsafe { *((&*default).pFunctionList as *const CK_VERSION) };
        assert_eq!((default_stamped.major, default_stamped.minor), (3, 2));
    }

    /// Control: a classic probe — backend answers literal 3.0 — keeps
    /// answering {3,0} and must not gain a phantom {3,1}.
    #[test]
    fn literal_3_0_probe_answers_3_0_and_not_3_1() {
        let probe =
            vec![iface(2, 40, Vec::new()), iface(3, 0, Vec::new()), iface(3, 2, Vec::new())];
        let mut st = super::build_interface_state(&probe, false);
        super::fixup_catalog(&mut st);
        assert_eq!(st.count, 3);
        let catalog = &st.catalog[..st.count as usize];
        let name = c"PKCS 11";

        let v30 = CK_VERSION { major: 3, minor: 0 };
        let hit = find_interface_in_catalog(catalog, Some(name), Some(&v30), 0)
            .expect("{3,0} must resolve when the backend offers literal 3.0");
        let stamped = unsafe { *((&*hit).pFunctionList as *const CK_VERSION) };
        assert_eq!((stamped.major, stamped.minor), (3, 0));

        let v31 = CK_VERSION { major: 3, minor: 1 };
        assert!(
            find_interface_in_catalog(catalog, Some(name), Some(&v31), 0).is_none(),
            "no phantom {{3,1}} for a literal-3.0 backend"
        );
    }

    /// Issue #28: a haskoki-class probe — backend answers literal {3,0}
    /// AND {3,1} — must answer both versions with their real,
    /// distinctly-stamped interfaces.
    #[test]
    fn haskoki_probe_answers_3_0_and_3_1() {
        let probe = vec![
            iface(2, 40, Vec::new()),
            iface(3, 0, Vec::new()),
            iface(3, 1, Vec::new()),
            iface(3, 2, Vec::new()),
        ];
        let mut st = super::build_interface_state(&probe, false);
        super::fixup_catalog(&mut st);
        assert_eq!(st.count, 4);
        let catalog = &st.catalog[..st.count as usize];
        let name = c"PKCS 11";

        for (major, minor) in [(3u8, 0u8), (3, 1)] {
            let version = CK_VERSION { major, minor };
            let hit = find_interface_in_catalog(catalog, Some(name), Some(&version), 0)
                .unwrap_or_else(|| panic!("{{{major},{minor}}} must resolve"));
            let stamped = unsafe { *((&*hit).pFunctionList as *const CK_VERSION) };
            assert_eq!((stamped.major, stamped.minor), (major, minor));
        }
    }

    /// W1-C7-05: the patched-function-list path NULLs exactly the
    /// backend-reported slots. Non-empty `null_functions` fixtures pin the
    /// patch branch per struct version (2.40 + 3.0 here; 3.2 below).
    #[test]
    fn patched_function_list_nulls_reported_slots_only() {
        let probe = vec![
            iface(2, 40, vec!["C_Encrypt".to_string(), "C_Decrypt".to_string()]),
            iface(3, 0, vec!["C_LoginUser".to_string()]),
            iface(3, 2, Vec::new()),
        ];
        let st = super::build_interface_state(&probe, false);
        // E0793: CK lists are packed on Windows; `is_some()`/`is_none()`
        // run on by-value copies.
        assert!(
            {
                let f = st.fl_2_40.C_Encrypt;
                f.is_none()
            },
            "C_Encrypt nulled"
        );
        assert!(
            {
                let f = st.fl_2_40.C_Decrypt;
                f.is_none()
            },
            "C_Decrypt nulled"
        );
        assert!(
            {
                let f = st.fl_2_40.C_SignInit;
                f.is_some()
            },
            "C_SignInit stays"
        );
        assert!(
            {
                let f = st.fl_3_0.C_LoginUser;
                f.is_none()
            },
            "C_LoginUser nulled"
        );
        assert!(
            {
                let f = st.fl_3_0.C_SessionCancel;
                f.is_some()
            },
            "C_SessionCancel stays"
        );
        assert!(
            {
                let f = st.fl_3_2.C_EncapsulateKey;
                f.is_some()
            },
            "3.2 unpatched stays"
        );
    }

    /// W1-C7-05: unknown names in `null_functions` are ignored — a newer
    /// daemon's function names must not break an older shim's patch loop
    /// or NULL unrelated slots.
    #[test]
    fn patched_function_list_ignores_unknown_names() {
        let probe = vec![iface(2, 40, vec!["C_NoSuchFunction".to_string(), String::new()])];
        let st = super::build_interface_state(&probe, false);
        assert!(
            {
                let f = st.fl_2_40.C_Encrypt;
                f.is_some()
            },
            "C_Encrypt stays"
        );
        assert!(
            {
                let f = st.fl_2_40.C_Login;
                f.is_some()
            },
            "C_Login stays"
        );
        assert!(
            {
                let f = st.fl_3_0.C_LoginUser;
                f.is_some()
            },
            "3.0 C_LoginUser stays"
        );
    }

    /// W1-C7-05: a 3.2-without-3.0 probe (BouncyHSM class) patches the 3.2
    /// list from its own null set and catalogs exactly {2.40, 3.2} — no
    /// invented {3,0} entry, and {3,0} lookups honestly miss.
    #[test]
    fn patched_3_2_without_3_0_catalogs_exactly_two_entries() {
        let probe =
            vec![iface(2, 40, Vec::new()), iface(3, 2, vec!["C_EncapsulateKey".to_string()])];
        let mut st = super::build_interface_state(&probe, false);
        super::fixup_catalog(&mut st);
        assert_eq!(st.count, 2);
        assert!(
            {
                let f = st.fl_3_2.C_EncapsulateKey;
                f.is_none()
            },
            "3.2 patch applies"
        );
        assert!(
            {
                let f = st.fl_3_2.C_DecapsulateKey;
                f.is_some()
            },
            "3.2 sibling stays"
        );
        let catalog = &st.catalog[..st.count as usize];
        let name = c"PKCS 11";
        let v32 = CK_VERSION { major: 3, minor: 2 };
        let hit = find_interface_in_catalog(catalog, Some(name), Some(&v32), 0)
            .expect("{3,2} must resolve when the backend offers 3.2");
        let stamped = unsafe { *((&*hit).pFunctionList as *const CK_VERSION) };
        assert_eq!((stamped.major, stamped.minor), (3, 2));
        let v30 = CK_VERSION { major: 3, minor: 0 };
        assert!(
            find_interface_in_catalog(catalog, Some(name), Some(&v30), 0).is_none(),
            "no invented {{3,0}} alias for a 3.2-without-3.0 backend"
        );
    }

    #[test]
    fn message_parameter_capability_is_cleared_before_reprobe() {
        let _guard = crate::tests::shim_state_test_guard();
        record_pointer_safe_message_parameters(true);
        clear_pointer_safe_message_parameters();
        assert!(!pointer_safe_message_parameters());
    }

    /// Q01 round 6 (M1): racing publication against invalidation must
    /// never tear the capability pair into `(false, false)` — that
    /// state skips re-qualification indefinitely and FNS-blocks
    /// surviving message operations. Barrier-started
    /// publisher/invalidator trios force the interleave every
    /// iteration (no sleeps); each round must settle on a clean
    /// publication win `(true, false)` or invalidation win
    /// `(false, true)`, and no mid-race snapshot may observe the
    /// torn pair either. Fails against the pre-fix pair of
    /// independent stores; passes structurally once publication and
    /// invalidation are single atomic transitions.
    #[test]
    #[cfg(not(miri))] // threaded interleave hammer; covered natively
    fn concurrent_publication_and_invalidation_never_torn() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};

        use super::capability_snapshot_for_tests;

        let _guard = crate::tests::shim_state_test_guard();
        // Start qualified so every snapshot reflects a race outcome —
        // never the legitimate pre-race initial state.
        record_pointer_safe_message_parameters(true);
        const ITERATIONS: usize = 3000;
        let barrier = Barrier::new(3);
        let writers_done = AtomicUsize::new(0);
        // A mid-scope panic would strand the writers at the barrier and
        // hang the join, so rounds record their verdict here and the
        // test asserts once the scope has joined.
        let torn = AtomicBool::new(false);
        let witness = std::sync::Mutex::new((false, false, 0usize, false));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..ITERATIONS {
                    barrier.wait();
                    record_pointer_safe_message_parameters(true);
                    writers_done.fetch_add(1, AtomicOrdering::Release);
                    barrier.wait();
                }
            });
            scope.spawn(|| {
                for _ in 0..ITERATIONS {
                    barrier.wait();
                    clear_pointer_safe_message_parameters();
                    writers_done.fetch_add(1, AtomicOrdering::Release);
                    barrier.wait();
                }
            });
            for round in 0..ITERATIONS {
                writers_done.store(0, AtomicOrdering::Relaxed);
                // Rendezvous: both writers race from here.
                barrier.wait();
                while writers_done.load(AtomicOrdering::Acquire) < 2 {
                    let (capability, dirty) = capability_snapshot_for_tests();
                    if !capability && !dirty {
                        torn.store(true, AtomicOrdering::Relaxed);
                        *witness.lock().unwrap_or_else(|e| e.into_inner()) =
                            (capability, dirty, round, true);
                    }
                }
                barrier.wait();
                let (capability, dirty) = capability_snapshot_for_tests();
                if (capability && !dirty) || (!capability && dirty) {
                    continue;
                }
                torn.store(true, AtomicOrdering::Relaxed);
                *witness.lock().unwrap_or_else(|e| e.into_inner()) =
                    (capability, dirty, round, false);
            }
        });
        let (capability, dirty, round, mid_race) =
            *witness.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            !torn.load(AtomicOrdering::Relaxed),
            "torn capability pair after publication/invalidation race: \
             cap={capability}/dirty={dirty} at round {round} \
             (mid_race={mid_race}); want a clean publication (true/false) \
             or invalidation (false/true) win — cap=false/dirty=false \
             skips re-qualification indefinitely",
        );
        // Restore the qualified default for later tests.
        record_pointer_safe_message_parameters(true);
    }

    /// Q01 round 6 (M1): a probe reply sampled before an invalidation
    /// must not erase the newer dirty mark when it arrives late.
    /// GREEN-only by construction: it pins the epoch-guarded install
    /// API introduced with the fix, which has no pre-fix counterpart
    /// (the race test above is the pre/post pair for the interleave).
    #[test]
    fn superseded_probe_reply_cannot_clear_newer_invalidation() {
        use super::{
            capability_snapshot_for_tests, install_pointer_safe_message_parameters,
            sample_message_capability_epoch,
        };

        let _guard = crate::tests::shim_state_test_guard();
        record_pointer_safe_message_parameters(true);
        // A re-qualification samples the epoch; a transport failure
        // invalidates before the reply arrives.
        let stale_epoch = sample_message_capability_epoch();
        clear_pointer_safe_message_parameters();
        // The superseded reply is rejected: still fail-closed, dirty kept.
        assert!(!install_pointer_safe_message_parameters(true, stale_epoch));
        assert!(!pointer_safe_message_parameters());
        assert_eq!(capability_snapshot_for_tests(), (false, true));
        // A reply sampled after the invalidation installs normally.
        let fresh_epoch = sample_message_capability_epoch();
        assert!(install_pointer_safe_message_parameters(true, fresh_epoch));
        assert!(pointer_safe_message_parameters());
        // A genuine lack installs fail-closed without the dirty mark.
        let lack_epoch = sample_message_capability_epoch();
        assert!(install_pointer_safe_message_parameters(false, lack_epoch));
        assert_eq!(capability_snapshot_for_tests(), (false, false));
        // Restore the qualified default for later tests.
        record_pointer_safe_message_parameters(true);
    }

    #[test]
    fn stride_absent_falls_back_to_three_ulongs() {
        assert_eq!(resolve_backend_attribute_stride(None, 8), Ok(24));
        assert_eq!(resolve_backend_attribute_stride(None, 4), Ok(12));
    }

    #[test]
    fn stride_advertised_value_wins() {
        // LLP64: packed CK_ATTRIBUTE stride 16 with a 4-byte ulong.
        assert_eq!(resolve_backend_attribute_stride(Some(16), 4), Ok(16));
        assert_eq!(resolve_backend_attribute_stride(Some(24), 8), Ok(24));
    }

    #[test]
    fn stride_rejects_hostile_values() {
        assert!(resolve_backend_attribute_stride(Some(0), 8).is_err());
        assert!(resolve_backend_attribute_stride(Some(7), 8).is_err(), "below any real layout");
        assert!(resolve_backend_attribute_stride(Some(300), 8).is_err());
    }

    /// This client's own D2 byte-order code: 1 on LE, 2 on BE.
    fn native_order() -> Option<u32> {
        Some(if cfg!(target_endian = "little") { 1 } else { 2 })
    }

    #[test]
    fn valid_advertised_widths_pass_through() {
        assert_eq!(resolve_backend_ulong_size(Some(4), native_order()), Ok((4, false)));
        assert_eq!(resolve_backend_ulong_size(Some(8), native_order()), Ok((8, false)));
        // Byte order may be unspecified (older daemon set the size only).
        assert_eq!(resolve_backend_ulong_size(Some(8), None), Ok((8, false)));
    }

    #[test]
    fn absent_width_falls_back_to_eight_d9() {
        // D9: no advertisement → assume 8 (LP64), flagged so the caller can warn.
        assert_eq!(resolve_backend_ulong_size(None, None), Ok((8, true)));
        assert_eq!(resolve_backend_ulong_size(None, native_order()), Ok((8, true)));
    }

    #[test]
    fn invalid_width_is_refused() {
        // Native order throughout so these pin the WIDTH refusal, not D6.
        assert!(resolve_backend_ulong_size(Some(2), native_order()).is_err());
        assert!(resolve_backend_ulong_size(Some(16), native_order()).is_err());
        assert!(resolve_backend_ulong_size(Some(0), native_order()).is_err());
    }

    /// W1-C7-08: out-of-contract byte orders are refused loudly — the
    /// contract is 1 (little) / 2 (big) / unspecified only (host_abi.rs).
    /// Falling through as "unspecified" would silently accept garbage.
    #[test]
    fn out_of_contract_byte_orders_refused() {
        for order in [0, 3, 99, u32::MAX] {
            let result = resolve_backend_ulong_size(Some(8), Some(order));
            assert!(result.is_err(), "order {order} is out of contract and must be refused");
            let err = result.unwrap_err();
            assert!(err.contains("byte order"), "refusal must name the field: {err}");
        }
    }

    /// W1-L5-08: unknown byte orders are refused at every size arm — the
    /// order check precedes the width check, so even an absent or
    /// invalid size cannot smuggle an out-of-contract order through.
    /// Confirms the W1-C7-08 (Task 12) shape; the refusal names the
    /// byte-order field on every arm.
    #[test]
    fn out_of_contract_byte_orders_refused_at_every_size_arm() {
        for order in [0, 3, 99, u32::MAX] {
            for size in [None, Some(4), Some(8), Some(0), Some(16)] {
                let result = resolve_backend_ulong_size(size, Some(order));
                assert!(result.is_err(), "order {order} with size {size:?} must be refused");
                let err = result.unwrap_err();
                assert!(err.contains("byte order"), "refusal must name the field: {err}");
            }
        }
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn big_endian_backend_refused_on_le_client_d6() {
        // D6: the wire carries native ulong bytes; a BE backend would corrupt
        // every multi-byte ulong for this LE client.
        assert!(resolve_backend_ulong_size(Some(8), Some(2)).is_err());
        // A little-endian or unspecified order is accepted.
        assert!(resolve_backend_ulong_size(Some(8), Some(1)).is_ok());
        assert!(resolve_backend_ulong_size(Some(8), None).is_ok());
    }

    #[test]
    #[cfg(target_endian = "big")]
    fn little_endian_backend_refused_on_be_client_d6() {
        // D6 mirror: on a BE client it is the LE advertisement that must be
        // refused, while BE (native) and unspecified pass.
        assert!(resolve_backend_ulong_size(Some(8), Some(1)).is_err());
        assert!(resolve_backend_ulong_size(Some(8), Some(2)).is_ok());
        assert!(resolve_backend_ulong_size(Some(8), None).is_ok());
    }

    /// R5/F1 snapshot-API policy: the snapshot is the discovery value, or
    /// 0 when the daemon predates the advertisement (legacy encoding).
    #[test]
    fn transport_version_snapshot_is_discovery_value_or_zero() {
        assert_eq!(resolve_mechanism_parameter_transport_version(None), 0);
        assert_eq!(resolve_mechanism_parameter_transport_version(Some(0)), 0);
        assert_eq!(resolve_mechanism_parameter_transport_version(Some(1)), 1);
        assert_eq!(resolve_mechanism_parameter_transport_version(Some(2)), 2);
    }

    /// R10 pure exact-value policy (cfg-gated, like the strings it checks):
    /// only the exact enable value arms the override — everything else
    /// fails closed.
    #[test]
    #[cfg(pkcs11_proxy_test_mechanism_params_v1)]
    fn override_enable_value_is_exact() {
        use std::ffi::OsStr;
        assert!(is_override_enable_value(Some(OsStr::new("enable-v1-test-only"))));
        for bad in [
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("yes-please")),
            Some(OsStr::new("ENABLE-V1-TEST-ONLY")),
            Some(OsStr::new("enable-v1-test-only ")),
        ] {
            assert!(!is_override_enable_value(bad), "must fail closed: {bad:?}");
        }
    }

    /// R10 step 7 (code-level): without the cfg the predicate is a `false`
    /// stub — no env read exists to take effect.
    #[test]
    #[cfg(not(pkcs11_proxy_test_mechanism_params_v1))]
    fn override_predicate_is_false_stub_without_cfg() {
        assert!(!test_mechanism_params_v1_override_enabled());
    }

    #[test]
    fn mechanism_abi_snapshot_passes_coherent_advertisement() {
        // Q04: a tag-10 ABI coherent with the resolved width/order
        // installs verbatim — all four ABIs, including both packed
        // layouts width/stride alone cannot name.
        use pkcs11_proxy_ng_types::shape_descriptors::ParamAbi;
        for (abi, width) in [
            (ParamAbi::Lp64NativeLe, 8),
            (ParamAbi::Ilp32NativeLe, 4),
            (ParamAbi::Llp64Packed1Le, 4),
            (ParamAbi::Ilp32Packed1Le, 4),
        ] {
            for order in [None, Some(1)] {
                assert_eq!(
                    super::resolve_backend_mechanism_abi(Some(abi), width, order),
                    Some(abi),
                    "coherent {abi:?} at width {width}, order {order:?}"
                );
            }
        }
    }

    #[test]
    fn mechanism_abi_snapshot_fails_closed_on_unknown_or_conflict() {
        // Q04: absent ABI, or an ABI contradicting the resolved probe
        // state, installs as unknown — struct prefixes fail closed
        // downstream while typed/byte-buffer paths keep working.
        use pkcs11_proxy_ng_types::shape_descriptors::ParamAbi;
        // Absent stays unknown at every width.
        for width in [4, 8] {
            assert_eq!(super::resolve_backend_mechanism_abi(None, width, Some(1)), None);
        }
        // Width conflict (incl. the D9 fallback width: an ILP32 ABI
        // against an unadvertised width that fell back to 8).
        assert_eq!(
            super::resolve_backend_mechanism_abi(Some(ParamAbi::Lp64NativeLe), 4, Some(1)),
            None,
        );
        assert_eq!(
            super::resolve_backend_mechanism_abi(Some(ParamAbi::Ilp32NativeLe), 8, Some(1)),
            None,
        );
        assert_eq!(
            super::resolve_backend_mechanism_abi(Some(ParamAbi::Ilp32Packed1Le), 8, None),
            None,
        );
        // Order conflict: every v1 ABI is little-endian.
        assert_eq!(
            super::resolve_backend_mechanism_abi(Some(ParamAbi::Ilp32NativeLe), 4, Some(2)),
            None,
        );
    }
}

#[cfg(test)]
mod copy_catalog_race_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    const CANARY: CK_FLAGS = 0x5A5A;

    /// Swap the probed catalog (1 entry) and the 3-entry static fallback
    /// under `probe` until it reports a violation or 2 s pass.
    fn violates_while_the_catalog_changes(mut probe: impl FnMut() -> bool) -> bool {
        let _guard = crate::tests::shim_state_test_guard();
        let state = Box::leak(Box::new(build_interface_state(&[], false)));
        fixup_catalog(state);
        let state: &'static InterfaceState = state;
        assert_eq!(state.count, 1);

        let stop = AtomicBool::new(false);
        let mut violated = false;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    *INTERFACE_STATE.write().unwrap() = Some(state);
                    *INTERFACE_STATE.write().unwrap() = None;
                }
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while !violated && Instant::now() < deadline {
                violated = probe();
            }
            stop.store(true, Ordering::Relaxed);
        });
        *INTERFACE_STATE.write().unwrap() = None;
        violated
    }

    fn canary_buffer() -> [CK_INTERFACE; 4] {
        [CK_INTERFACE {
            pInterfaceName: std::ptr::null_mut(),
            pFunctionList: std::ptr::null_mut(),
            flags: CANARY,
        }; 4]
    }

    /// The length check and the copy must see the same catalog. A
    /// `C_Finalize` on another thread can swap in the longer fallback in
    /// between, which would write past the caller's buffer. The real buffer
    /// is larger than the length passed in, so an overrun hits a canary,
    /// not memory the test does not own.
    #[test]
    fn copy_never_exceeds_the_callers_length() {
        assert!(!violates_while_the_catalog_changes(|| {
            let mut buf = canary_buffer();
            // SAFETY: `buf` has 4 entries and only 1 is offered.
            let written = unsafe { copy_catalog(buf.as_mut_ptr(), 1) };
            written > 1 || buf[1..].iter().any(|entry| entry.flags != CANARY)
        }));
    }

    /// `CKR_OK` must come with entries: a catalog that outgrows the buffer
    /// mid-call is `CKR_BUFFER_TOO_SMALL`, never success with a zero count.
    #[test]
    fn get_interface_list_never_succeeds_with_no_entries() {
        assert!(!violates_while_the_catalog_changes(|| {
            let mut buf = canary_buffer();
            let mut count: CK_ULONG = 1;
            // SAFETY: `buf` has 4 entries and only 1 is offered.
            let rv = unsafe { crate::C_GetInterfaceList(buf.as_mut_ptr(), &mut count) };
            rv == CKR_OK as CK_RV && count == 0
        }));
    }
}

#[cfg(test)]
mod function_list_padding_tests {
    use super::*;

    fn padding<T>(list: *const T) -> Vec<u8> {
        (size_of::<CK_VERSION>()..align_of::<T>())
            // SAFETY: the offset is inside `T`, after its leading `CK_VERSION`.
            .map(|offset| unsafe { list.cast::<u8>().add(offset).read_volatile() })
            .collect()
    }

    /// Applications may compare function lists byte for byte (pkcs11test
    /// does), and a C module's lists are static data with zeroed padding.
    /// The shim's must be too, not whatever was in memory before.
    #[test]
    fn function_lists_have_zeroed_padding() {
        let mut state = Box::new(build_interface_state(&[], false));
        fixup_catalog(&mut state);
        for (list, bytes) in [
            ("probed 2.40", padding(&state.fl_2_40)),
            ("probed 3.0", padding(&state.fl_3_0)),
            ("probed 3.1", padding(&state.fl_3_1)),
            ("probed 3.2", padding(&state.fl_3_2)),
            ("static 2.40", padding(crate::function_list::get_function_list())),
            ("static 3.0", padding(crate::function_list_3_0::get_function_list_3_0())),
            ("static 3.2", padding(crate::function_list_3_2::get_function_list_3_2())),
        ] {
            assert!(bytes.iter().all(|byte| *byte == 0), "{list}: {bytes:02x?}");
        }
    }
}
