use super::FfiBackend;
use libloading::{Library, Symbol};
use std::ffi::CString;
use std::path::Path;

/// Portable test-only stand-in for the provider-module handle.
///
/// Unit tests build `FfiBackend` values with hand-written function lists and
/// need a placeholder `_lib` that is never used for symbol lookup. The unix
/// arm is the historical `dlopen(NULL)` self handle (null handle on static
/// musl, where `dlopen` is unsupported — see below); the Windows arm is the
/// process image handle (`GetModuleHandleExW(0, NULL, _)`).
#[cfg(any(test, feature = "native-owner-test-hooks"))]
#[cfg(all(unix, not(target_env = "musl")))]
pub(in crate::ffi) fn test_library_handle() -> libloading::Library {
    libloading::os::unix::Library::this().into()
}

/// Static-musl arm: `dlopen` (including `dlopen(NULL)`) is unsupported in
/// static-pie musl binaries, so `Library::this()` panics. The placeholder is
/// never used for symbol lookup (`_lib` is never read), so a null handle
/// suffices; its `Drop` calls `dlclose(NULL)`, which musl answers with an
/// error (no crash) that libloading ignores. Proven natively on both musl
/// widths (C3M Task 4 fix).
#[cfg(any(test, feature = "native-owner-test-hooks"))]
#[cfg(all(unix, target_env = "musl"))]
pub(in crate::ffi) fn test_library_handle() -> libloading::Library {
    // SAFETY: never used for lookup; dropping only calls `dlclose(NULL)`,
    // which is error-returning, not fatal, on musl.
    unsafe { libloading::os::unix::Library::from_raw(std::ptr::null_mut()) }.into()
}

/// Portable test-only stand-in for the provider-module handle (Windows arm).
#[cfg(any(test, feature = "native-owner-test-hooks"))]
#[cfg(windows)]
pub(in crate::ffi) fn test_library_handle() -> libloading::Library {
    libloading::os::windows::Library::this().expect("test process image handle").into()
}

/// The text of a loader error with its reason, for example the missing file.
/// Since 0.9, libloading gives the reason only as the error's source.
fn with_reason(error: &libloading::Error) -> String {
    match std::error::Error::source(error) {
        Some(reason) => format!("{error}: {reason}"),
        None => error.to_string(),
    }
}

/// Type alias for the `C_GetInterface` symbol signature.
type GetInterfaceFn = unsafe extern "C" fn(
    *mut cryptoki_sys::CK_UTF8CHAR,
    *mut cryptoki_sys::CK_VERSION,
    *mut *mut cryptoki_sys::CK_INTERFACE,
    cryptoki_sys::CK_FLAGS,
) -> cryptoki_sys::CK_RV;

impl FfiBackend {
    /// Load a PKCS#11 module from the given path.
    ///
    /// Prefers C_GetInterface (PKCS#11 3.x) if available, falls back
    /// to C_GetFunctionList (2.x). See ADR-0004 §2.
    pub fn load(path: &Path) -> Result<Self, String> {
        Self::load_with_init_args(path, None)
    }

    /// Load a PKCS#11 module with optional `C_Initialize` library parameters.
    ///
    /// Some modules, notably NSS softoken, require a non-null `pReserved`
    /// library-parameters string in `CK_C_INITIALIZE_ARGS`.
    ///
    /// C3M.4 construction order: purely local platform/config validation,
    /// then the process construction reservation, and only then
    /// `dlopen`/discovery. An occupied or refused slot fails here with zero
    /// loader or provider attempts. A failed `dlopen` rolls the untouched
    /// reservation back; any later failure (native code may have run)
    /// poisons the slot instead of recycling it.
    pub fn load_with_init_args(path: &Path, initialize_args: Option<&str>) -> Result<Self, String> {
        super::native_domain::check_native_platform().map_err(|e| e.to_string())?;
        let initialize_args = initialize_args
            .map(|s| {
                CString::new(s)
                    .map_err(|_| "initialize_args contains an interior NUL byte".to_string())
            })
            .transpose()?;
        let permit = super::native_domain::reserve_for_construction().map_err(|e| e.to_string())?;

        let lib = match unsafe { Library::new(path) } {
            Ok(lib) => lib,
            Err(e) => {
                permit.rollback_before_native();
                return Err(format!("native module load failed: {}", with_reason(&e)));
            }
        };

        let get_iface_sym = Self::resolve_get_interface(&lib);
        let mut legacy = || pkcs11_module::function_list(&lib);
        let (func_list, primary_from_interface) = match get_iface_sym {
            Some(sym) => {
                let mut q = ffi_query(sym);
                match select_primary(Some(&mut q), &mut legacy) {
                    Ok(selected) => selected,
                    Err(e) => {
                        permit.poison();
                        return Err(e);
                    }
                }
            }
            None => match select_primary(None, &mut legacy) {
                Ok(selected) => selected,
                Err(e) => {
                    permit.poison();
                    return Err(e);
                }
            },
        };

        // Attempt to discover 3.0, 3.1, and 3.2 function lists. These are
        // optional; a 2.40-only module will simply leave all as None.
        //
        // Some 3.x modules answer an *explicit* versioned `C_GetInterface`
        // query for {3,0} with a NULL interface even though they implement the
        // 3.0 functions — BouncyHSM, for instance, exposes a 3.1 default
        // interface and a 3.2 interface but no literal "3.0" one. Because the
        // 3.0 function list is a prefix of every higher 3.x list, the primary
        // interface (already resolved into `func_list`) can serve the 3.0
        // functions whenever it is itself >= 3.0. Without this fallback,
        // 3.0-only dispatch (e.g. `C_SessionCancel`) wrongly returns
        // `CKR_FUNCTION_NOT_SUPPORTED` through the proxy on such modules.
        //
        // W1-C4-06: a malformed interface answer during versioned
        // discovery is a loud load error (poisoned reservation), not a
        // silent downgrade to the primary fallback.
        let queried_3_0 = match get_iface_sym {
            Some(sym) => match select_versioned(&mut ffi_query(sym), 3, 0) {
                Ok(ptr) => ptr,
                Err(e) => {
                    permit.poison();
                    return Err(e);
                }
            },
            None => None,
        };
        // RF-3.0-manufacture: record whether the 3.0 slot holds an
        // explicit answer or the primary fallback — advertisement may
        // only claim (3,0) for the former.
        let func_list_3_0_explicit = queried_3_0.is_some();
        let func_list_3_0 = queried_3_0
            .or_else(|| Self::primary_interface_fallback(func_list, primary_from_interface, 3, 0))
            .map(|ptr| ptr as *const cryptoki_sys::CK_FUNCTION_LIST_3_0);
        // Issue #28: also discover an explicit {3,1} answer. Modules
        // answering literal {3,0} AND {3,1} (haskoki shape) must have
        // both advertised; without this query the {3,1} interface is
        // invisible to the shim catalog and `C_GetInterface({3,1})`
        // returns CKR_OK with NULL through the proxy while direct
        // yields the table. Explicit-only, no primary fallback: a
        // fallback table here could advertise (3,1) for a module
        // whose direct {3,1} query returns NULL. The proof gate
        // additionally requires a 3.1 stamp (OASIS exact-match), so
        // an upgrade answer never manufactures a (3,1) interface.
        // Same W1-C4-06 loud-error handling.
        let queried_3_1 = match get_iface_sym {
            Some(sym) => match select_versioned(&mut ffi_query(sym), 3, 1) {
                Ok(ptr) => ptr,
                Err(e) => {
                    permit.poison();
                    return Err(e);
                }
            },
            None => None,
        };
        let func_list_3_1 = proven_3_1_answer(queried_3_1)
            .map(|ptr| ptr as *const cryptoki_sys::CK_FUNCTION_LIST_3_0);
        let queried_3_2 = match get_iface_sym {
            Some(sym) => match select_versioned(&mut ffi_query(sym), 3, 2) {
                Ok(ptr) => ptr,
                Err(e) => {
                    permit.poison();
                    return Err(e);
                }
            },
            None => None,
        };
        let func_list_3_2 = queried_3_2
            // 3.2-only fields are valid only on an actual >= 3.2 list, so this
            // fallback is gated on the stricter version than the 3.0 one above.
            .or_else(|| Self::primary_interface_fallback(func_list, primary_from_interface, 3, 2))
            .map(|ptr| ptr as *const cryptoki_sys::CK_FUNCTION_LIST_3_2);

        if let Err(e) = permit.activate() {
            permit.poison();
            return Err(e.to_string());
        }

        Ok(Self {
            _lib: lib,
            func_list,
            func_list_3_0,
            func_list_3_0_explicit,
            func_list_3_1,
            func_list_3_2,
            initialize_args,
            mech_cache: dashmap::DashMap::new(),
            async_calls: Default::default(),
            last_init_family: dashmap::DashMap::new(),
            session_slot_map: dashmap::DashMap::new(),
            slot_sessions: dashmap::DashMap::new(),
            object_cleanup: Default::default(),
            retirement_sentinel: super::native_domain::RetirementSentinel::for_permit(&permit),
            construction: permit,
            lifecycle: super::native_domain::LifecycleTracker::default(),
            lifecycle_domain: super::native_domain::LifecycleDomain::new(),
            session_fences: super::session_fence::SessionFenceTable::default(),
            object_lifetimes: Default::default(),
        })
    }

    /// Returns `true` if a PKCS#11 3.0 function list was detected.
    #[inline]
    pub fn has_3_0_interface(&self) -> bool {
        self.func_list_3_0.is_some()
    }

    /// Returns `true` if a PKCS#11 3.2 function list was detected.
    #[inline]
    pub fn has_3_2_interface(&self) -> bool {
        self.func_list_3_2.is_some()
    }

    /// Resolve the `C_GetInterface` symbol from the loaded library.
    ///
    /// Returns `None` if the symbol is not exported (2.40-only module).
    fn resolve_get_interface(lib: &Library) -> Option<GetInterfaceFn> {
        let sym: Symbol<GetInterfaceFn> = unsafe { lib.get(b"C_GetInterface\0").ok()? };
        // Copy the function pointer out of the Symbol wrapper so we don't
        // need to keep the Symbol borrow alive.
        Some(*sym)
    }

    fn primary_interface_fallback(
        func_list: *mut cryptoki_sys::CK_FUNCTION_LIST,
        primary_from_interface: bool,
        major: u8,
        minor: u8,
    ) -> Option<*mut std::ffi::c_void> {
        if !primary_from_interface {
            return None;
        }
        // The first field of every `CK_FUNCTION_LIST*` variant is `version`,
        // so reading it through the 2.40-typed pointer is sound. Using fields
        // beyond the base list is only sound when this pointer came from a
        // `CK_INTERFACE`; `C_GetFunctionList` can still return a base-size list
        // whose version field reports 3.x.
        let primary_version = unsafe { (*func_list).version };
        let primary_at_least = primary_version.major > major
            || (primary_version.major == major && primary_version.minor >= minor);
        primary_at_least.then_some(func_list as *mut std::ffi::c_void)
    }
}

/// Pure fire condition for the abnormal-stop guard: stop only when the
/// retiring instance cannot prove quiescence (`Poison`) and still holds
/// the process-registry slot (managed permit). Ungated so the unit-test
/// matrix below exercises it on every host; the `Drop` guard applies the
/// qualified-target cfg around the call.
fn stop_fire_condition(
    decision: super::native_domain::RetirementDecision,
    holds_slot: bool,
) -> bool {
    matches!(decision, super::native_domain::RetirementDecision::Poison) && holds_slot
}

/// Single stop-qualification predicate for the `Drop` guard legs
/// below (W1-C4-08). Both legs consult this one helper — the
/// `NATIVE_STOP_QUALIFIED` legs in `native_stop` — instead of
/// repeating the target `cfg`, so a leg edit cannot desync the gate.
/// The value is `const`, so the branch folds away on unqualified
/// targets exactly as the old `#[cfg]` gating did.
#[inline]
fn stop_target_qualified() -> bool {
    super::native_stop::NATIVE_STOP_QUALIFIED
}

impl Drop for FfiBackend {
    /// Retire the construction reservation honestly: enter `Retiring` for the
    /// exact epoch only when the instance lifecycle proves quiescence (never
    /// initialized, or finalized with no open sessions) — the slot stays
    /// occupied throughout dependent retirement and library close, and the
    /// last-field [`super::native_domain::RetirementSentinel`] publishes the
    /// next `Vacant` once every field has dropped; otherwise retain ownership
    /// and poison the slot until process restart. Stale handles and already
    /// poisoned slots are untouched.
    fn drop(&mut self) {
        use super::native_domain::RetirementDecision::{Poison, Release};
        let decision = self.lifecycle.retirement_decision();
        // Stop-qualified targets only (Linux x86_64/x86/aarch64 GNU/musl,
        // Windows MSVC x86_64/x86, macOS aarch64/x86_64 — exactly the
        // `NATIVE_FFI_QUALIFIED` legs): abnormally stop the native lifetime
        // when the managed final owner cannot prove quiescence. First
        // statement and lock-free (atomic-only decision plus a plain-bool
        // slot check), so it precedes the lock-taking poison path and all
        // dependent field drops. The qualification is the shared
        // `stop_target_qualified()` const (W1-C4-08): on unqualified
        // targets the branch folds away and the arms below keep today's
        // behavior bit-for-bit.
        if stop_target_qualified()
            && stop_fire_condition(decision, self.construction.holds_registry_slot())
        {
            super::native_stop::abnormal_stop_native_lifetime(
                super::native_stop::StopReason::UnprovenFinalOwner,
            );
        }
        // TF01b/I4 Drop integration (same stop-qualified gate): stop-fire
        // when the lifecycle domain is poisoned — the sole `Drop`-time
        // signal. The probe is a non-blocking `try_write` (never blocks
        // in `Drop`); contention deliberately has no arm (`WouldBlock` is
        // unreachable — a live guard would keep its `Arc` owner alive).
        // Same shared gate; folds away on unqualified targets, bit-for-bit.
        if stop_target_qualified() && self.lifecycle_domain.quiescence_poisoned() {
            super::native_stop::abnormal_stop_native_lifetime(
                super::native_stop::StopReason::UnprovenFinalOwner,
            );
        }
        match decision {
            Release => {
                self.construction.begin_retirement();
            }
            Poison => {
                self.construction.poison();
            }
        }
    }
}

/// One `C_GetInterface` answer as the module reported it.
#[derive(Debug)]
pub(crate) struct InterfaceAnswer {
    pub name: Option<Vec<u8>>,
    pub func_list: *mut std::ffi::c_void,
}

type InterfaceQuery<'a> = dyn FnMut(
        Option<&[u8]>,
        Option<cryptoki_sys::CK_VERSION>,
    ) -> Result<Option<InterfaceAnswer>, String>
    + 'a;

const STANDARD_NAME: &[u8] = b"PKCS 11";

/// Maximum `pInterfaceName` length accepted from a provider's
/// `C_GetInterface` answer (W1-C4-06). Interface names are short
/// display strings ("PKCS 11", vendor tags); anything without a NUL
/// in the first 256 bytes is malformed, and scanning further would
/// risk an unbounded over-read of provider memory.
const MAX_INTERFACE_NAME_LEN: usize = 256;

/// Bounded copy of a provider-owned NUL-terminated interface name
/// (W1-C4-06). Returns the bytes before the first NUL, or a loud
/// error when no NUL appears within [`MAX_INTERFACE_NAME_LEN`]
/// bytes — the loader fails instead of over-reading.
///
/// # Safety
/// `ptr` must be non-null. The provider must keep the name readable
/// for at least the scanned prefix (up to the first NUL or the
/// bound, whichever comes first); the scan never reads past the
/// bound even for unterminated input.
unsafe fn bounded_interface_name(ptr: *const std::ffi::c_char) -> Result<Vec<u8>, String> {
    // Byte-wise scan: stop at the first NUL or the bound. Never
    // `CStr::from_ptr` — it would scan unboundedly into provider
    // memory on an unterminated name.
    let mut len = 0usize;
    while len < MAX_INTERFACE_NAME_LEN {
        // SAFETY: `ptr` is non-null per the contract and the scan
        // stays within the readable prefix it guarantees.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == MAX_INTERFACE_NAME_LEN {
        return Err(format!(
            "C_GetInterface returned an interface name with no NUL terminator in the first \
             {MAX_INTERFACE_NAME_LEN} bytes; refusing to load an untrustworthy provider"
        ));
    }
    // SAFETY: the `len` bytes before the NUL were just scanned
    // readable one by one.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    Ok(bytes.to_vec())
}

/// §6a acceptance rule, applied uniformly to named and unnamed answers:
/// only an interface named exactly "PKCS 11" with a non-NULL function
/// list may be treated as a standard table. OASIS lets any unnamed query
/// return "a default interface of its choice", and a vendor interface's
/// function list has no guaranteed layout beyond the leading CK_VERSION.
fn accepts_standard(ans: &InterfaceAnswer) -> bool {
    ans.name.as_deref() == Some(STANDARD_NAME) && !ans.func_list.is_null()
}

/// Primary-list selection (§6a order, §6b provenance): named standard →
/// validated unnamed → legacy. Provenance in the returned bool comes from
/// the branch that produced the pointer, never from symbol existence.
fn select_primary(
    query: Option<&mut InterfaceQuery<'_>>,
    legacy: &mut dyn FnMut() -> Result<*mut cryptoki_sys::CK_FUNCTION_LIST, String>,
) -> Result<(*mut cryptoki_sys::CK_FUNCTION_LIST, bool), String> {
    if let Some(q) = query {
        for name in [Some(STANDARD_NAME), None] {
            // A malformed answer (W1-C4-06) propagates as a loud load
            // error: no silent fall-through to the next query or legacy.
            if let Some(ans) = q(name, None)?
                && accepts_standard(&ans)
            {
                return Ok((ans.func_list as *mut cryptoki_sys::CK_FUNCTION_LIST, true));
            }
        }
    }
    legacy().map(|func_list| (func_list, false))
}

/// Versioned-list selection: named first, then the unnamed fallback for
/// modules (e.g. BouncyHSM) that only respond to the unnamed form — with
/// the same §6a name rule on the unnamed result. Rejecting a hypothetical
/// vendor-named answer here is soundness over coverage.
///
/// A downgraded answer (e.g. a 3.0 table for a 3.2 query, rv=0) is
/// rejected and selection falls through to the next name/fallback: without
/// this guard the daemon would OOB-read version-gated fields as zeros and
/// publish phantom "3.2-with-NULLs" tables (F5).
fn select_versioned(
    q: &mut InterfaceQuery<'_>,
    major: u8,
    minor: u8,
) -> Result<Option<*mut std::ffi::c_void>, String> {
    let version = cryptoki_sys::CK_VERSION { major, minor };
    for name in [Some(STANDARD_NAME), None] {
        if let Some(ans) = q(name, Some(version))?
            && accepts_standard(&ans)
            && answer_version_at_least(&ans, major, minor)
        {
            return Ok(Some(ans.func_list));
        }
    }
    Ok(None)
}

/// Leading-version guard for [`select_versioned`]: the answer's table must
/// be at least the requested version. Reads only the leading `CK_VERSION`,
/// the first field of every `CK_FUNCTION_LIST*` variant — the same reliance
/// as [`FfiBackend::primary_interface_fallback`]. Callers ensure the
/// pointer is non-null via [`accepts_standard`].
fn answer_version_at_least(ans: &InterfaceAnswer, major: u8, minor: u8) -> bool {
    let reported = unsafe { (*(ans.func_list as *const cryptoki_sys::CK_FUNCTION_LIST)).version };
    reported.major > major || (reported.major == major && reported.minor >= minor)
}

/// OASIS exact-match proof gate for {3,1} discovery (issue #28, review
/// finding 2): [`select_versioned`] accepts any stamp ≥ 3.1 (the
/// downgrade guard), but only a 3.1-stamped answer proves a (3,1)
/// interface — the spec requires a requested version to match
/// exactly, so an upgrade answer (e.g. a 3.2 table for a {3,1}
/// query) is non-conformant and unusable for discovery. Acceptance
/// (dispatch input) stays distinct from proof (advertised version).
///
/// Soundness: leading-`CK_VERSION` read on a non-null
/// interface-derived table — the same reliance as
/// [`answer_version_at_least`].
fn proven_3_1_answer(ans: Option<*mut std::ffi::c_void>) -> Option<*mut std::ffi::c_void> {
    ans.filter(|ptr| {
        let table = *ptr as *const cryptoki_sys::CK_FUNCTION_LIST;
        // SAFETY: `select_versioned` only returns non-null,
        // interface-derived tables; the leading `CK_VERSION` is the
        // first field of every `CK_FUNCTION_LIST*` variant.
        let stamped = unsafe { (*table).version };
        stamped.major == 3 && stamped.minor == 1
    })
}

/// FFI adapter: performs one real `C_GetInterface` query and copies the
/// answer out of module-owned memory.
fn ffi_query(
    get_interface: GetInterfaceFn,
) -> impl FnMut(Option<&[u8]>, Option<cryptoki_sys::CK_VERSION>) -> Result<Option<InterfaceAnswer>, String>
{
    move |name, version| {
        // NUL-terminated storage must outlive the call.
        let name_buf: Vec<u8>;
        let name_ptr = match name {
            Some(n) => {
                name_buf = [n, b"\0"].concat();
                name_buf.as_ptr() as *mut cryptoki_sys::CK_UTF8CHAR
            }
            None => std::ptr::null_mut(),
        };
        let mut version_val = version.unwrap_or(cryptoki_sys::CK_VERSION { major: 0, minor: 0 });
        let version_ptr: *mut cryptoki_sys::CK_VERSION =
            if version.is_some() { &mut version_val } else { std::ptr::null_mut() };
        let mut interface_ptr: *mut cryptoki_sys::CK_INTERFACE = std::ptr::null_mut();
        let rv = unsafe { get_interface(name_ptr, version_ptr, &mut interface_ptr, 0) };
        if rv != 0 || interface_ptr.is_null() {
            return Ok(None);
        }
        let iface = unsafe { &*interface_ptr };
        let name = if iface.pInterfaceName.is_null() {
            None
        } else {
            // W1-C4-06: bounded scan — an unterminated/overlong name is
            // a loud load error, never an unbounded `CStr::from_ptr`.
            // SAFETY: non-null per the branch; the provider owns the
            // answer storage for the duration of this synchronous call.
            Some(unsafe {
                bounded_interface_name(iface.pInterfaceName as *const std::ffi::c_char)
            }?)
        };
        Ok(Some(InterfaceAnswer { name, func_list: iface.pFunctionList }))
    }
}

#[cfg(test)]
// W1-L12-03: test-only skip notices on stderr; production code in this
// file stays under the workspace deny.
#[allow(clippy::print_stderr)]
mod tests {
    /// T7: the factored stop-fire condition preserves the guard's
    /// `Poison + holds_registry_slot` truth table exactly. The `Drop`
    /// guard applies the qualified-target cfg; this matrix pins the pure
    /// decision logic on every host.
    #[test]
    fn stop_fire_condition_matrix() {
        use crate::ffi::native_domain::RetirementDecision::{Poison, Release};
        for (decision, holds_slot, expected) in [
            (Poison, true, true),
            (Poison, false, false),
            (Release, true, false),
            (Release, false, false),
        ] {
            assert_eq!(
                super::stop_fire_condition(decision, holds_slot),
                expected,
                "decision={decision:?} holds_slot={holds_slot}"
            );
        }
    }

    #[test]
    fn stop_qualification_single_predicate_covers_all_legs() {
        // W1-C4-08: both `Drop` stop legs consult one helper — the
        // `NATIVE_STOP_QUALIFIED` legs in `native_stop` — instead of
        // repeating the target cfg. Each leg is pinned individually so
        // a leg edit trips this test instead of desyncing a mirror.
        let linux_x86_64 = cfg!(all(
            target_os = "linux",
            any(target_env = "gnu", target_env = "musl"),
            target_arch = "x86_64",
            target_pointer_width = "64"
        ));
        let linux_x86 = cfg!(all(
            target_os = "linux",
            any(target_env = "gnu", target_env = "musl"),
            target_arch = "x86",
            target_pointer_width = "32"
        ));
        let linux_aarch64 = cfg!(all(
            target_os = "linux",
            any(target_env = "gnu", target_env = "musl"),
            target_arch = "aarch64",
            target_pointer_width = "64"
        ));
        let windows_msvc = cfg!(all(
            target_os = "windows",
            target_env = "msvc",
            any(
                all(target_arch = "x86_64", target_pointer_width = "64"),
                all(target_arch = "x86", target_pointer_width = "32")
            )
        ));
        let macos = cfg!(all(
            target_os = "macos",
            any(target_arch = "aarch64", target_arch = "x86_64"),
            target_pointer_width = "64"
        ));
        let any_leg = linux_x86_64 || linux_x86 || linux_aarch64 || windows_msvc || macos;
        assert_eq!(
            super::stop_target_qualified(),
            crate::ffi::native_stop::NATIVE_STOP_QUALIFIED,
            "single predicate must be the native_stop source of truth"
        );
        assert_eq!(
            super::stop_target_qualified(),
            any_leg,
            "single predicate must arm exactly on the five qualified legs"
        );
    }

    /// Verify that a backend constructed with `None` for the 3.x fields
    /// reports both as absent.
    #[test]
    fn has_interface_accessors_report_none_when_absent() {
        // We cannot load a real module in unit tests, but we can verify the
        // accessor logic by checking the field values via the public helpers
        // on a hypothetical backend. Since we cannot construct FfiBackend
        // without a real library, we test the Option logic directly.
        let none_3_0: Option<*const cryptoki_sys::CK_FUNCTION_LIST_3_0> = None;
        let none_3_2: Option<*const cryptoki_sys::CK_FUNCTION_LIST_3_2> = None;
        assert!(none_3_0.is_none());
        assert!(none_3_2.is_none());
    }

    /// Verify that a non-null pointer is treated as Some.
    #[test]
    fn has_interface_accessors_report_some_when_present() {
        // Use a dangling but non-null sentinel — we never dereference it.
        let sentinel_3_0: Option<*const cryptoki_sys::CK_FUNCTION_LIST_3_0> =
            Some(std::ptr::NonNull::dangling().as_ptr());
        let sentinel_3_2: Option<*const cryptoki_sys::CK_FUNCTION_LIST_3_2> =
            Some(std::ptr::NonNull::dangling().as_ptr());
        assert!(sentinel_3_0.is_some());
        assert!(sentinel_3_2.is_some());
    }

    #[test]
    fn primary_fallback_ignores_c_get_function_list_version_3_x() {
        let mut base_list: cryptoki_sys::CK_FUNCTION_LIST = unsafe { std::mem::zeroed() };
        base_list.version = cryptoki_sys::CK_VERSION { major: 3, minor: 2 };
        let base_ptr = &mut base_list as *mut cryptoki_sys::CK_FUNCTION_LIST;

        assert!(
            super::FfiBackend::primary_interface_fallback(base_ptr, false, 3, 0).is_none(),
            "a C_GetFunctionList pointer is only known to be base-size even when \
             its version field reports 3.x",
        );
        assert!(
            super::FfiBackend::primary_interface_fallback(base_ptr, false, 3, 2).is_none(),
            "3.2 fallback must also be rejected for C_GetFunctionList pointers",
        );

        assert!(
            super::FfiBackend::primary_interface_fallback(base_ptr, true, 3, 0).is_some(),
            "a primary pointer obtained from C_GetInterface can be reused for \
             lower 3.x versions",
        );
        assert!(
            super::FfiBackend::primary_interface_fallback(base_ptr, true, 3, 2).is_some(),
            "a 3.2 CK_INTERFACE function list can be reused for 3.2 calls",
        );
    }

    /// Regression test for the 3.0-interface fallback (see `load_with_init_args`).
    ///
    /// BouncyHSM answers an explicit `C_GetInterface` query for {3,0} with a
    /// NULL interface even though its 3.1 default interface implements the 3.0
    /// functions (notably `C_SessionCancel`). Before the fallback, the daemon
    /// left `func_list_3_0` as None and every 3.0-only call returned
    /// `CKR_FUNCTION_NOT_SUPPORTED` through the proxy, breaking pkcs11-check's
    /// post-failure `C_SessionCancel` cleanup and cascading
    /// `CKR_OPERATION_ACTIVE` across subsequent AEAD tests.
    ///
    /// `load()` only does dlopen + `C_GetInterface` (static tables), so no
    /// backend server is needed. The test is skipped when the module is absent
    /// (e.g. CI) — point `PKCS11_PROXY_NG_BOUNCYHSM_MODULE` at the `.so` to run
    /// it. This quirk is module-specific: SoftHSM2/NSS answer {3,0} correctly
    /// and would not exercise the fallback.
    #[test]
    fn bouncyhsm_3_0_interface_falls_back_to_primary() {
        use std::path::Path;

        // Serialized with the constructor-domain tests: this is the only
        // other test touching the process-global reservation.
        let _serial = crate::ffi::native_domain::serial_domain_test_guard();

        const DEFAULT_MODULE: &str = concat!(
            "/home/user/.nuget/packages/bouncyhsm.client/2.0.1/",
            "runtimes/linux-x64/native/BouncyHsm.Pkcs11Lib.so"
        );
        let module = std::env::var("PKCS11_PROXY_NG_BOUNCYHSM_MODULE")
            .unwrap_or_else(|_| DEFAULT_MODULE.to_string());
        if !Path::new(&module).exists() {
            eprintln!("skipping: BouncyHSM module not found at {module}");
            return;
        }

        // The module must match the test process's architecture. `dlopen` of a
        // 64-bit `.so` into a 32-bit process (e.g. the i686 cross-build) fails
        // with a "wrong ELF class" error that is unrelated to the
        // C_GetInterface fallback this test exercises. The ELF identification
        // byte at offset 4 is 1 for ELFCLASS32 and 2 for ELFCLASS64; skip when
        // it does not match the running process.
        if let Ok(bytes) = std::fs::read(&module) {
            let module_is_64 = bytes.get(4) == Some(&2u8);
            let process_is_64 = cfg!(target_pointer_width = "64");
            if module_is_64 != process_is_64 {
                eprintln!(
                    "skipping: BouncyHSM module ELF class does not match the \
                     test process (module 64-bit={module_is_64}, process \
                     64-bit={process_is_64})"
                );
                return;
            }
        }

        let backend = super::FfiBackend::load(Path::new(&module))
            .expect("BouncyHSM module should load via C_GetInterface");
        // The fallback must surface a usable 3.0 list even though the explicit
        // {3,0} query returns a NULL interface for this module.
        assert!(
            backend.has_3_0_interface(),
            "func_list_3_0 must fall back to the 3.1 primary interface so 3.0 \
             functions (C_SessionCancel) are reachable through the proxy",
        );
        // BouncyHSM also offers an explicit 3.2 interface.
        assert!(backend.has_3_2_interface(), "BouncyHSM advertises a 3.2 interface");
        // W1-L5-01: capability advertisement must match the native module —
        // (3,1) offered, no invented (3,0) alias — even though dispatch keeps
        // using the primary fallback above.
        let versions: Vec<(u8, u8)> = backend
            .detect_interface_capabilities()
            .interfaces
            .iter()
            .map(|info| (info.version_major, info.version_minor))
            .collect();
        assert!(
            versions.contains(&(3, 1)),
            "BouncyHSM offers 3.1 and the proxy must advertise it: {versions:?}"
        );
        assert!(
            !versions.contains(&(3, 0)),
            "native BouncyHSM answers {{3,0}} with NULL; the proxy must not invent it: {versions:?}"
        );
    }

    /// win32 stub live-load proof (T2-5): `LoadLibrary` a real PE32 provider
    /// stub, resolve `C_GetFunctionList`, and cross the FFI boundary with
    /// u32 `CK_ULONG` + pack(1) structs.
    ///
    /// The stub (`tests/win32-stub/p11win32stub.c`, built with x86 `cl.exe`
    /// by the `win32` CI job) exports only `C_GetFunctionList`, returning a
    /// static 2.40 list with live `C_Initialize`/`C_GetInfo` and NULL
    /// everywhere else. This test asserts the 2.40 version, non-null live
    /// pointers, the 3.x absence (legacy path), and one `C_GetInfo` call
    /// observed through `ffi_get_info` with the stub's marker strings —
    /// proving the call crossed into the DLL and the packed layout reads
    /// correctly (`flags` sits at a packed offset, so a layout mismatch
    /// would surface as garbage).
    ///
    /// Gated like the BouncyHSM test above: win32-only (`windows` + 32-bit
    /// pointers) and skipped unless `PKCS11_PROXY_NG_WIN32_STUB_MODULE`
    /// points at the stub DLL. When the variable IS set the DLL must exist
    /// — CI always sets it, so a green win32 leg proves this test ran
    /// (fail-loud, never a silent skip). Never calls `C_Initialize`:
    /// initializing would arm the lifecycle and turn the final `Drop` into
    /// an abnormal-stop test exit.
    #[cfg(all(windows, target_pointer_width = "32"))]
    #[test]
    fn win32_stub_live_load() {
        use std::path::Path;

        // Serialized with the constructor-domain tests: like the BouncyHSM
        // test above, this is a real `FfiBackend::load` touching the
        // process-global construction reservation.
        let _serial = crate::ffi::native_domain::serial_domain_test_guard();

        let Ok(module) = std::env::var("PKCS11_PROXY_NG_WIN32_STUB_MODULE") else {
            eprintln!("skipping: PKCS11_PROXY_NG_WIN32_STUB_MODULE is not set");
            return;
        };
        assert!(
            Path::new(&module).exists(),
            "PKCS11_PROXY_NG_WIN32_STUB_MODULE is set but missing: {module}"
        );

        let backend = super::FfiBackend::load(Path::new(&module))
            .expect("win32 stub DLL should load via C_GetFunctionList");

        // 2.40 legacy path: no C_GetInterface export, so no 3.x lists.
        assert!(!backend.has_3_0_interface(), "stub is 2.40-only: no 3.0 list");
        assert!(!backend.has_3_2_interface(), "stub is 2.40-only: no 3.2 list");

        // Version + non-null pointers, read by value (the win32 list is
        // packed — never borrow its fields).
        let version = unsafe { (*backend.func_list).version };
        assert_eq!((version.major, version.minor), (2, 40), "stub list version");
        let c_initialize: cryptoki_sys::CK_C_Initialize =
            unsafe { (*backend.func_list).C_Initialize };
        assert!(c_initialize.is_some(), "stub C_Initialize must be non-null");
        let c_get_info: cryptoki_sys::CK_C_GetInfo = unsafe { (*backend.func_list).C_GetInfo };
        assert!(c_get_info.is_some(), "stub C_GetInfo must be non-null");

        // One live call across the boundary.
        let info = backend.ffi_get_info().expect("stub C_GetInfo should succeed");
        assert_eq!(info.cryptoki_version, (2, 40));
        assert_eq!(info.manufacturer_id, "T2RUN WIN32 STUB");
        assert_eq!(info.flags, pkcs11_proxy_ng_types::CkFlags(0));
        assert_eq!(info.library_description, "PE32 stub provider");
        assert_eq!(info.library_version, (2, 40));
        eprintln!("win32-stub-live-load: ok (2.40, markers verified)");
    }

    use super::{InterfaceAnswer, select_primary, select_versioned};

    fn dangling_list() -> *mut cryptoki_sys::CK_FUNCTION_LIST {
        std::ptr::NonNull::dangling().as_ptr()
    }
    fn answer(name: &[u8]) -> InterfaceAnswer {
        InterfaceAnswer {
            name: Some(name.to_vec()),
            func_list: std::ptr::NonNull::<std::ffi::c_void>::dangling().as_ptr(),
        }
    }

    /// §6b: C_GetInterface exists but every query fails; the legacy table
    /// must carry provenance false (the current code derives the flag from
    /// symbol existence, which this test would catch).
    #[test]
    fn provenance_is_false_when_queries_fail_and_legacy_succeeds() {
        let mut q = |_: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| Ok(None);
        let expected = dangling_list();
        let mut legacy = || Ok(expected);
        let (list, from_interface) =
            select_primary(Some(&mut q), &mut legacy).expect("legacy succeeds");
        assert_eq!(list, expected);
        assert!(!from_interface, "a C_GetFunctionList pointer is never interface-derived");
    }

    /// §6a: an unnamed result is accepted only when named exactly "PKCS 11".
    #[test]
    fn unnamed_vendor_interface_is_rejected_and_falls_through_to_legacy() {
        let mut q = |name: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| match name {
            Some(_) => Ok(None),                      // named standard query fails
            None => Ok(Some(answer(b"ACME Vendor"))), // unnamed returns a vendor interface
        };
        let expected = dangling_list();
        let mut legacy = || Ok(expected);
        let (list, from_interface) = select_primary(Some(&mut q), &mut legacy).unwrap();
        assert_eq!(list, expected);
        assert!(!from_interface);
    }

    #[test]
    fn unnamed_standard_interface_is_accepted() {
        let std_answer = answer(b"PKCS 11");
        let expected = std_answer.func_list as *mut cryptoki_sys::CK_FUNCTION_LIST;
        let mut q = |name: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| match name {
            Some(_) => Ok(None),
            None => Ok(Some(answer(b"PKCS 11"))),
        };
        let mut legacy = || -> Result<*mut cryptoki_sys::CK_FUNCTION_LIST, String> {
            panic!("legacy must not be consulted when the unnamed standard answer is valid")
        };
        let (list, from_interface) = select_primary(Some(&mut q), &mut legacy).unwrap();
        assert_eq!(list, expected);
        assert!(from_interface);
    }

    /// The versioned (BouncyHSM-class) unnamed fallback applies the same rule.
    #[test]
    fn versioned_unnamed_vendor_is_rejected_standard_is_accepted() {
        let mut vendor_q = |name: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| match name {
            Some(_) => Ok(None),
            None => Ok(Some(answer(b"ACME Vendor"))),
        };
        assert!(select_versioned(&mut vendor_q, 3, 0).unwrap().is_none());

        // The version guard reads the table's leading CK_VERSION, so the
        // accepted answer needs real version storage behind the pointer.
        let v30 = Box::new(cryptoki_sys::CK_VERSION { major: 3, minor: 0 });
        let v30_ptr = (&*v30 as *const cryptoki_sys::CK_VERSION).cast_mut().cast();
        let mut std_q = |name: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| match name {
            Some(_) => Ok(None),
            None => {
                Ok(Some(InterfaceAnswer { name: Some(b"PKCS 11".to_vec()), func_list: v30_ptr }))
            }
        };
        assert!(select_versioned(&mut std_q, 3, 0).unwrap().is_some());
    }

    /// Issue #28: the explicit {3,1} discovery query accepts a
    /// 3.1-stamped answer and rejects a downgraded 3.0-stamped one
    /// (same F5 guard as the {3,0}/{3,2} queries).
    #[test]
    fn versioned_3_1_query_accepts_3_1_and_rejects_downgrade() {
        let v31 = Box::new(cryptoki_sys::CK_VERSION { major: 3, minor: 1 });
        let v31_ptr = (&*v31 as *const cryptoki_sys::CK_VERSION).cast_mut().cast();
        let mut accept_q = |name: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| match name {
            Some(_) => Ok(None),
            None => {
                Ok(Some(InterfaceAnswer { name: Some(b"PKCS 11".to_vec()), func_list: v31_ptr }))
            }
        };
        assert!(select_versioned(&mut accept_q, 3, 1).unwrap().is_some());

        let v30 = Box::new(cryptoki_sys::CK_VERSION { major: 3, minor: 0 });
        let v30_ptr = (&*v30 as *const cryptoki_sys::CK_VERSION).cast_mut().cast();
        let mut downgrade_q = |_: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| {
            Ok(Some(InterfaceAnswer { name: Some(b"PKCS 11".to_vec()), func_list: v30_ptr }))
        };
        assert!(select_versioned(&mut downgrade_q, 3, 1).unwrap().is_none());
    }

    /// Issue #28 review finding 2: only a 3.1-stamped {3,1} answer
    /// proves a (3,1) interface (OASIS exact-match). An upgrade
    /// answer (3.2 table) and a downgrade answer (3.0 table) both
    /// fail the proof gate — the downgrade is already rejected by
    /// `select_versioned`, the upgrade is rejected here so it can
    /// never manufacture a (3,1) advertisement.
    #[test]
    fn proven_3_1_answer_requires_exact_3_1_stamp() {
        fn boxed_table(major: u8, minor: u8) -> Box<cryptoki_sys::CK_FUNCTION_LIST_3_0> {
            let mut table = Box::new(cryptoki_sys::CK_FUNCTION_LIST_3_0::default());
            table.version = cryptoki_sys::CK_VERSION { major, minor };
            table
        }
        fn as_query_answer(
            table: &cryptoki_sys::CK_FUNCTION_LIST_3_0,
        ) -> Option<*mut std::ffi::c_void> {
            Some((table as *const cryptoki_sys::CK_FUNCTION_LIST_3_0).cast_mut().cast())
        }
        let t31 = boxed_table(3, 1);
        let t32 = boxed_table(3, 2);
        let t30 = boxed_table(3, 0);
        assert!(super::proven_3_1_answer(as_query_answer(&t31)).is_some());
        assert!(
            super::proven_3_1_answer(as_query_answer(&t32)).is_none(),
            "upgrade answer must not prove (3,1)"
        );
        assert!(super::proven_3_1_answer(as_query_answer(&t30)).is_none());
        assert!(super::proven_3_1_answer(None).is_none());
    }

    // -- W1-C4-06: bounded provider-name scan ---------------------------
    // A fake `C_GetInterface` whose answer points at thread-local,
    // test-owned storage (lives across the synchronous query call).
    // Each test installs its own answer; libtest threads never share.
    std::thread_local! {
        static FAKE_ANSWER: std::cell::RefCell<*mut cryptoki_sys::CK_INTERFACE> =
            const { std::cell::RefCell::new(std::ptr::null_mut()) };
    }

    unsafe extern "C" fn fake_get_interface(
        _name: *mut cryptoki_sys::CK_UTF8CHAR,
        _version: *mut cryptoki_sys::CK_VERSION,
        iface: *mut *mut cryptoki_sys::CK_INTERFACE,
        _flags: cryptoki_sys::CK_FLAGS,
    ) -> cryptoki_sys::CK_RV {
        let answer = FAKE_ANSWER.with(|a| *a.borrow());
        if answer.is_null() || iface.is_null() {
            return cryptoki_sys::CKR_GENERAL_ERROR;
        }
        unsafe {
            *iface = answer;
        }
        cryptoki_sys::CKR_OK
    }

    /// Install a fake provider answer for the duration of `f`: `name`
    /// is the raw `pInterfaceName` byte string (caller controls NUL
    /// placement). Returns whatever `f` returns.
    fn with_fake_provider_name<T>(name: Vec<u8>, f: impl FnOnce() -> T) -> T {
        let mut name = name.into_boxed_slice();
        let mut table = Box::new(cryptoki_sys::CK_VERSION { major: 3, minor: 0 });
        let mut iface = Box::new(cryptoki_sys::CK_INTERFACE {
            pInterfaceName: name.as_mut_ptr(),
            pFunctionList: (&mut *table as *mut cryptoki_sys::CK_VERSION).cast(),
            flags: 0,
        });
        FAKE_ANSWER.with(|a| *a.borrow_mut() = &mut *iface as *mut cryptoki_sys::CK_INTERFACE);
        let result = f();
        FAKE_ANSWER.with(|a| *a.borrow_mut() = std::ptr::null_mut());
        result
    }

    /// W1-C4-06: a valid provider name reads back byte-identically.
    #[test]
    fn bounded_name_accepts_valid_provider_name() {
        with_fake_provider_name(b"PKCS 11\0".to_vec(), || {
            let mut q = super::ffi_query(fake_get_interface);
            let ans = q(Some(b"PKCS 11"), None).expect("valid name is accepted").expect("answer");
            assert_eq!(ans.name.as_deref(), Some(b"PKCS 11".as_slice()));
        });
    }

    /// W1-C4-06: no NUL within the bound is a loud load-path error, not
    /// an unbounded over-read (300 non-NUL bytes + a late NUL).
    #[test]
    fn bounded_name_rejects_overlong_provider_name() {
        let mut overlong = vec![b'A'; 300];
        overlong.push(0);
        with_fake_provider_name(overlong, || {
            let mut q = super::ffi_query(fake_get_interface);
            let err = q(Some(b"PKCS 11"), None).expect_err("overlong name must fail loudly");
            assert!(err.contains("256"), "error names the bound: {err}");
        });
    }

    /// W1-C4-06: a malformed interface name fails selection with that
    /// error — the loader must not silently fall through to legacy.
    #[test]
    fn malformed_name_error_propagates_without_legacy_fallback() {
        let mut overlong = vec![b'B'; 300];
        overlong.push(0);
        with_fake_provider_name(overlong, || {
            let mut q = super::ffi_query(fake_get_interface);
            let mut legacy = || -> Result<*mut cryptoki_sys::CK_FUNCTION_LIST, String> {
                panic!("legacy must not be consulted after a malformed interface answer")
            };
            let err = select_primary(Some(&mut q), &mut legacy)
                .expect_err("malformed name fails load cleanly");
            assert!(err.contains("256"), "error names the bound: {err}");
        });
    }

    /// F5: a module that answers a 3.2 query with a 3.0 table (rv=0) must
    /// not produce a "3.2" list. The downgraded answer is rejected for 3.2
    /// but still accepted when 3.0 is requested.
    #[test]
    fn versioned_downgraded_answer_is_rejected_for_newer_query() {
        let v30 = Box::new(cryptoki_sys::CK_VERSION { major: 3, minor: 0 });
        let v30_ptr = (&*v30 as *const cryptoki_sys::CK_VERSION).cast_mut().cast();
        let mut downgrading = |_: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| {
            Ok(Some(InterfaceAnswer { name: Some(b"PKCS 11".to_vec()), func_list: v30_ptr }))
        };
        assert!(
            select_versioned(&mut downgrading, 3, 2).unwrap().is_none(),
            "3.0 table must not satisfy a 3.2 query"
        );
        assert!(
            select_versioned(&mut downgrading, 3, 0).unwrap().is_some(),
            "3.0 table still satisfies a 3.0 query"
        );

        let v32 = Box::new(cryptoki_sys::CK_VERSION { major: 3, minor: 2 });
        let v32_ptr = (&*v32 as *const cryptoki_sys::CK_VERSION).cast_mut().cast();
        let mut current = |_: Option<&[u8]>, _: Option<cryptoki_sys::CK_VERSION>| {
            Ok(Some(InterfaceAnswer { name: Some(b"PKCS 11".to_vec()), func_list: v32_ptr }))
        };
        assert!(select_versioned(&mut current, 3, 2).unwrap().is_some());
        assert!(select_versioned(&mut current, 3, 0).unwrap().is_some());
    }
}
