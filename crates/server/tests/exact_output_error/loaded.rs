//! Public C-ABI tests also runnable unchanged against the accepted C2B base.
#![allow(clippy::unnecessary_cast)]
// Fixed test IDs only, emitted after native assertions and shutdown.
#![allow(clippy::print_stdout)]
use super::*;
use cryptoki_sys::*;
use libloading::Library;
use pkcs11_proxy_ng_backend::FfiBackend;
use std::{path::PathBuf, ptr, sync::OnceLock};

#[allow(dead_code)]
#[path = "../../../../tests/ffi_oracles/exact_outputs/src/lib.rs"]
mod oracle_types;
use oracle_types::{ExactOracleObservation, ExactOracleScenario};

static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn required_path(key: &str) -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os(key)
            .unwrap_or_else(|| panic!("{key} is required for the explicit loaded-shim gate")),
    );
    assert!(path.is_file(), "{key} must identify a built library");
    path
}

struct Harness {
    functions: CK_FUNCTION_LIST_3_2,
    native: CK_FUNCTION_LIST_3_2,
    session: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
    oracle: Library,
    _shim: std::mem::ManuallyDrop<Library>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<tokio::task::JoinHandle<()>>,
    backend: Arc<dyn Pkcs11Backend>,
    previous_endpoint: Option<std::ffi::OsString>,
    teardown_done: bool,
}
impl Harness {
    async fn start() -> Self {
        let oracle_path = required_path("PKCS11_PROXY_EXACT_ORACLE_LIB");
        let backend = Arc::new(FfiBackend::load(&oracle_path).expect("load native exact oracle"));
        let (endpoint, stop, server) = service(backend.clone()).await;
        let previous_endpoint = std::env::var_os("PKCS11_PROXY_ENDPOINT");
        unsafe { std::env::set_var("PKCS11_PROXY_ENDPOINT", endpoint) };
        let shim = unsafe { Library::new(required_path("PKCS11_PROXY_SHIM_LIB")) }
            .expect("load actual shim");
        let oracle = unsafe { Library::new(oracle_path) }.unwrap();
        let tables = |library: &Library| unsafe {
            let get = library
                .get::<unsafe extern "C" fn(
                    CK_UTF8CHAR_PTR,
                    CK_VERSION_PTR,
                    CK_INTERFACE_PTR_PTR,
                    CK_FLAGS,
                ) -> CK_RV>(b"C_GetInterface\0")
                .unwrap();
            let mut interface = ptr::null_mut();
            let mut version = CK_VERSION { major: 3, minor: 2 };
            assert_eq!(get(ptr::null_mut(), &mut version, &mut interface, 0), CKR_OK);
            assert!(!interface.is_null());
            *((*interface).pFunctionList.cast::<CK_FUNCTION_LIST_3_2>())
        };
        let functions = tables(&shim);
        let native = tables(&oracle);
        let mut session = 0;
        let mut key = 0;
        unsafe {
            assert_eq!(functions.C_Initialize.unwrap()(ptr::null_mut()), CKR_OK);
            let mut count = 0;
            assert_eq!(
                functions.C_GetSlotList.unwrap()(CK_TRUE, ptr::null_mut(), &mut count),
                CKR_OK
            );
            let mut slots = vec![0; count as usize];
            assert_eq!(
                functions.C_GetSlotList.unwrap()(CK_TRUE, slots.as_mut_ptr(), &mut count),
                CKR_OK
            );
            assert_eq!(
                functions.C_OpenSession.unwrap()(
                    slots[0],
                    CKF_SERIAL_SESSION | CKF_RW_SESSION,
                    ptr::null_mut(),
                    None,
                    &mut session
                ),
                CKR_OK
            );
            assert_eq!(
                functions.C_CreateObject.unwrap()(session, ptr::null_mut(), 0, &mut key),
                CKR_OK
            );
        }
        Self {
            functions,
            native,
            session,
            key,
            oracle,
            _shim: std::mem::ManuallyDrop::new(shim),
            stop: Some(stop),
            server: Some(server),
            backend,
            previous_endpoint,
            teardown_done: false,
        }
    }

    /// Successful teardown checks every required outcome before its caller can
    /// emit a completion marker. Finalize the native backend before requesting
    /// server stop, so graceful completion cannot race our explicit finalize.
    /// The shim retains an idle connection; aborting that now-finalized server
    /// is expected, but a server panic or failed stop delivery is not.
    async fn shutdown(mut self) {
        self.teardown_done = true;
        let close_rv = unsafe { (self.functions.C_CloseSession.unwrap())(self.session) };
        let finalize_rv = unsafe { (self.functions.C_Finalize.unwrap())(ptr::null_mut()) };
        self.restore_endpoint();
        let backend_finalize = self.backend.finalize();
        let stop_delivered = self.stop.take().is_some_and(|stop| stop.send(()).is_ok());
        let server = self.server.take().expect("explicit shutdown owns its server task");
        server.abort();
        let joined = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server abort must settle before the cleanup deadline");
        assert_eq!(close_rv, CKR_OK, "loaded cleanup C_CloseSession failed");
        assert_eq!(finalize_rv, CKR_OK, "loaded cleanup C_Finalize failed");
        backend_finalize.expect("loaded cleanup backend finalize failed");
        assert!(stop_delivered, "loaded cleanup server stop delivery failed");
        match joined {
            Ok(()) => {}
            Err(error) if error.is_cancelled() => {} // this shutdown explicitly aborted it
            Err(error) => panic!("loaded cleanup server task failed: {error}"),
        }
    }

    fn restore_endpoint(&self) {
        unsafe {
            match &self.previous_endpoint {
                Some(value) => std::env::set_var("PKCS11_PROXY_ENDPOINT", value),
                None => std::env::remove_var("PKCS11_PROXY_ENDPOINT"),
            }
        }
    }

    /// Panic-path best effort only. No success marker depends on this path;
    /// explicit successful shutdown above performs and checks its own cleanup.
    fn teardown_sync_best_effort(&mut self) {
        if self.teardown_done {
            return;
        }
        self.teardown_done = true;
        unsafe {
            (self.functions.C_CloseSession.unwrap())(self.session);
            (self.functions.C_Finalize.unwrap())(ptr::null_mut());
        }
        self.restore_endpoint();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
    fn scenario(&self, scenario: ExactOracleScenario) {
        unsafe {
            assert_eq!(
                self.oracle
                    .get::<unsafe extern "C" fn(*const ExactOracleScenario) -> u32>(
                        b"ExactOracle_SetScenario\0"
                    )
                    .unwrap()(&scenario),
                0
            );
            assert_eq!(
                self.oracle
                    .get::<unsafe extern "C" fn() -> u32>(b"ExactOracle_ResetObservation\0")
                    .unwrap()(),
                0
            );
        }
    }
    fn observation(&self) -> ExactOracleObservation {
        let mut out = ExactOracleObservation::default();
        unsafe {
            assert_eq!(
                self.oracle
                    .get::<unsafe extern "C" fn(*mut ExactOracleObservation) -> u32>(
                        b"ExactOracle_GetObservation\0"
                    )
                    .unwrap()(&mut out),
                0
            )
        };
        out
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        self.teardown_sync_best_effort();
    }
}

/// Drive the loaded shim's `*Init` entry points for one byte-call slot.
///
/// # Safety
///
/// `functions` must be the live loaded-shim function list with every
/// `*Init` entry point selected by `index` non-null; `session`/`key` must
/// be a live session and key usable for those inits. The caller must hold
/// the test-global `LOCK`, serializing against harness teardown.
unsafe fn prepare_byte(
    functions: &CK_FUNCTION_LIST_3_2,
    session: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
    index: usize,
) {
    let mut mechanism =
        CK_MECHANISM { mechanism: CKM_RSA_PKCS, pParameter: ptr::null_mut(), ulParameterLen: 0 };
    let mut init = |function: CK_C_EncryptInit| unsafe {
        assert_eq!(function.unwrap()(session, &mut mechanism, key), CKR_OK)
    };
    match index {
        0 | 1 => init(functions.C_SignInit),
        2 => init(functions.C_SignRecoverInit),
        3 => init(functions.C_VerifyRecoverInit),
        6..=8 => init(functions.C_EncryptInit),
        9..=11 => init(functions.C_DecryptInit),
        12 => init(functions.C_EncryptInit),
        13 => init(functions.C_DecryptInit),
        14 => {
            init(functions.C_SignInit);
            init(functions.C_EncryptInit);
        }
        15 => {
            init(functions.C_DecryptInit);
            init(functions.C_VerifyInit);
        }
        _ => {}
    }
    if matches!(index, 4 | 5 | 12 | 13) {
        unsafe { assert_eq!(functions.C_DigestInit.unwrap()(session, &mut mechanism), CKR_OK) };
    }
}

/// Dispatch one byte-call entry point through the loaded shim.
///
/// # Safety
///
/// Same loaded-shim/session/key/`LOCK` contract as `prepare_byte`, plus
/// the called entry point's output contract: `length` must be non-null
/// and writable, and when `out` is non-null it must be writable for the
/// `*length` capacity.
unsafe fn byte_call(
    functions: &CK_FUNCTION_LIST_3_2,
    session: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
    index: usize,
    out: CK_BYTE_PTR,
    length: CK_ULONG_PTR,
) -> CK_RV {
    let input_functions = [
        functions.C_Sign,
        None,
        functions.C_SignRecover,
        functions.C_VerifyRecover,
        functions.C_Digest,
        None,
        functions.C_Encrypt,
        functions.C_EncryptUpdate,
        None,
        functions.C_Decrypt,
        functions.C_DecryptUpdate,
        None,
        functions.C_DigestEncryptUpdate,
        functions.C_DecryptDigestUpdate,
        functions.C_SignEncryptUpdate,
        functions.C_DecryptVerifyUpdate,
    ];
    if index < input_functions.len()
        && let Some(function) = input_functions[index]
    {
        return unsafe { function(session, ptr::null_mut(), 0, out, length) };
    }
    let final_function = match index {
        1 => functions.C_SignFinal,
        5 => functions.C_DigestFinal,
        8 => functions.C_EncryptFinal,
        11 => functions.C_DecryptFinal,
        17 => functions.C_GetOperationState,
        _ => None,
    };
    if let Some(function) = final_function {
        return unsafe { function(session, out, length) };
    }
    let mut mechanism =
        CK_MECHANISM { mechanism: CKM_RSA_PKCS, pParameter: ptr::null_mut(), ulParameterLen: 0 };
    unsafe { functions.C_WrapKey.unwrap()(session, &mut mechanism, key, key, out, length) }
}

/// `C_GetOperationState` in [`byte_call`].
const STATE: usize = 17;
/// The daemon seals saved state: a nonce of 12 bytes and a tag of 16. The caller
/// needs room for them, and the provider is told about the rest.
const SEAL: CK_ULONG = 28;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn exact_byte_error_effects_roundtrip_through_loaded_shim_and_native_oracle() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let mut failures = Vec::new();
    for index in 0..18 {
        let seal = if index == STATE { SEAL } else { 0 };
        for present in [false, true] {
            for (action, returned) in [(0, 0), (1, 7), (1, 0), (1, CK_ULONG::MAX as u64)] {
                unsafe { prepare_byte(&harness.functions, harness.session, harness.key, index) };
                let scenario = ExactOracleScenario {
                    rv: CKR_FUNCTION_FAILED as u64,
                    length_action: action,
                    returned_length: returned,
                    ..Default::default()
                };
                let mut output = [0xa5u8; 4 + SEAL as usize];
                let mut length = if present { 4 + seal } else { 77 };
                harness.scenario(scenario);
                let rv = unsafe {
                    byte_call(
                        &harness.functions,
                        harness.session,
                        harness.key,
                        index,
                        if present { output.as_mut_ptr() } else { ptr::null_mut() },
                        &mut length,
                    )
                };
                let observation = harness.observation();
                let expected = if action == 1 && (present || returned != 0) {
                    (returned as CK_ULONG).saturating_add(seal)
                } else if present {
                    4 + seal
                } else {
                    77
                };
                if rv != CKR_FUNCTION_FAILED
                    || length != expected
                    || output != [0xa5u8; 4 + SEAL as usize]
                    || observation.calls != 1
                {
                    failures.push(format!("function={index} present={present} action={action} returned={returned} rv={rv} length={length} expected={expected} calls={}", observation.calls));
                }
                assert_eq!(observation.capacity_read, u32::from(present));
                if present {
                    assert_eq!(observation.incoming_capacity, 4);
                }
                // The direct native oracle confirms store-zero versus no-store;
                // the proxy deliberately reports neither on arbitrary query errors.
                harness.scenario(scenario);
                let mut direct_length = if present { 4 } else { 77 };
                unsafe {
                    byte_call(
                        &harness.native,
                        1,
                        41,
                        index,
                        if present { output.as_mut_ptr() } else { ptr::null_mut() },
                        &mut direct_length,
                    )
                };
                assert_eq!(harness.observation().length_stores, action as u64);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of 144 exact ABI cases failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::exact_byte_error_effects_roundtrip_through_loaded_shim_and_native_oracle"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn exact_message_error_effects_roundtrip_without_changing_operation_settlement() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let mut mechanism =
        CK_MECHANISM { mechanism: CKM_AES_GCM, pParameter: ptr::null_mut(), ulParameterLen: 0 };
    unsafe {
        assert_eq!(
            harness.functions.C_MessageEncryptInit.unwrap()(
                harness.session,
                &mut mechanism,
                harness.key
            ),
            CKR_OK
        )
    };
    for _ in 0..2 {
        let mut iv = [0x11; 12];
        let mut tag = [0x22; 16];
        let mut length = 77;
        let mut parameter = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: 12,
            ulIvFixedBits: 0,
            ivGenerator: CKG_GENERATE_COUNTER_XOR,
            pTag: tag.as_mut_ptr(),
            ulTagBits: 128,
        };
        harness.scenario(ExactOracleScenario {
            rv: CKR_FUNCTION_FAILED as u64,
            length_action: 1,
            returned_length: 7,
            parameter_action: 1,
            ..Default::default()
        });
        let rv = unsafe {
            harness.functions.C_EncryptMessage.unwrap()(
                harness.session,
                (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
                std::mem::size_of_val(&parameter) as CK_ULONG,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut length,
            )
        };
        assert_eq!(harness.observation().calls, 1);
        assert_eq!(rv, CKR_FUNCTION_FAILED);
        assert_eq!(length, 7);
        assert_eq!(iv[0], 0x42);
        assert_eq!(tag, [0x22; 16]);
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::exact_message_error_effects_roundtrip_without_changing_operation_settlement"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn exact_begin_error_effects_preserve_initialized_iv_and_operation() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let mut mechanism =
        CK_MECHANISM { mechanism: CKM_AES_GCM, pParameter: ptr::null_mut(), ulParameterLen: 0 };
    unsafe {
        assert_eq!(
            harness.functions.C_MessageEncryptInit.unwrap()(
                harness.session,
                &mut mechanism,
                harness.key
            ),
            CKR_OK
        )
    };
    for _ in 0..2 {
        let mut iv = [0x11u8; 12];
        let mut tag = [0xa5u8; 16];
        let mut parameter = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: 12,
            ulIvFixedBits: 0,
            ivGenerator: CKG_GENERATE_COUNTER_XOR,
            pTag: tag.as_mut_ptr(),
            ulTagBits: 128,
        };
        harness.scenario(ExactOracleScenario {
            rv: CKR_FUNCTION_FAILED as u64,
            parameter_action: 1,
            ..Default::default()
        });
        let rv = unsafe {
            harness.functions.C_EncryptMessageBegin.unwrap()(
                harness.session,
                (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
                std::mem::size_of_val(&parameter) as CK_ULONG,
                ptr::null_mut(),
                0,
            )
        };
        assert_eq!(rv, CKR_FUNCTION_FAILED);
        assert_eq!(harness.observation().calls, 1);
        assert_eq!(iv[0], 0x42, "native initialized Begin IV effect must survive errors");
        assert_eq!(tag, [0xa5; 16]);
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::exact_begin_error_effects_preserve_initialized_iv_and_operation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn exported_sign_rejects_a_wrong_sized_structure_before_native_or_memory_access() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let mut mechanism =
        CK_MECHANISM { mechanism: CKM_KIP_MAC, pParameter: ptr::null_mut(), ulParameterLen: 0 };
    unsafe {
        assert_eq!(
            harness.functions.C_MessageSignInit.unwrap()(
                harness.session,
                &mut mechanism,
                harness.key
            ),
            CKR_OK
        )
    };
    let mut output = [0xa5u8; 8];
    let mut length = 8;
    let poison = std::ptr::without_provenance_mut::<std::ffi::c_void>(1);
    harness.scenario(ExactOracleScenario { rv: CKR_OK as u64, ..Default::default() });
    // CKM_KIP_MAC takes a structure with pointers. Bytes of another length cannot be
    // that structure. This holds for every signing entry point, including the Next
    // feed form whose signature length pointer is NULL.
    for bytes in [1, std::mem::size_of::<CK_GCM_MESSAGE_PARAMS>() as CK_ULONG] {
        let results = unsafe {
            [
                harness.functions.C_SignMessage.unwrap()(
                    harness.session,
                    poison,
                    bytes,
                    ptr::null_mut(),
                    0,
                    output.as_mut_ptr(),
                    &mut length,
                ),
                harness.functions.C_SignMessageBegin.unwrap()(harness.session, poison, bytes),
                harness.functions.C_SignMessageNext.unwrap()(
                    harness.session,
                    poison,
                    bytes,
                    ptr::null_mut(),
                    0,
                    output.as_mut_ptr(),
                    &mut length,
                ),
                harness.functions.C_SignMessageNext.unwrap()(
                    harness.session,
                    poison,
                    bytes,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                ),
            ]
        };
        assert_eq!(results, [CKR_MECHANISM_PARAM_INVALID; 4]);
        assert_eq!(output, [0xa5; 8]);
        assert_eq!(length, 8);
        assert_eq!(harness.observation().calls, 0);
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::exported_sign_rejects_a_wrong_sized_structure_before_native_or_memory_access"
    );
}

/// The number of cases of [`message_call`].
const MESSAGE_CALLS: usize = 13;

/// One message call with the given parameter. The data is empty.
///
/// # Safety
///
/// `functions` must be a loaded function list, with the message operations of `session`
/// active. `parameter` must be what the provider of `functions` reads for them.
unsafe fn message_call(
    functions: &CK_FUNCTION_LIST_3_2,
    session: CK_SESSION_HANDLE,
    index: usize,
    parameter: CK_VOID_PTR,
    parameter_len: CK_ULONG,
) -> CK_RV {
    let (s, p, n, f) = (session, parameter, parameter_len, functions);
    let null = ptr::null_mut();
    let mut output = [0_u8; 8];
    let mut length = output.len() as CK_ULONG;
    let (out, len) = (output.as_mut_ptr(), &mut length as CK_ULONG_PTR);
    let end = CKF_END_OF_MESSAGE;
    unsafe {
        match index {
            0 => f.C_EncryptMessage.unwrap()(s, p, n, null, 0, null, 0, out, len),
            1 => f.C_EncryptMessageBegin.unwrap()(s, p, n, null, 0),
            2 => f.C_EncryptMessageNext.unwrap()(s, p, n, null, 0, out, len, end),
            3 => f.C_DecryptMessage.unwrap()(s, p, n, null, 0, null, 0, out, len),
            4 => f.C_DecryptMessageBegin.unwrap()(s, p, n, null, 0),
            5 => f.C_DecryptMessageNext.unwrap()(s, p, n, null, 0, out, len, end),
            6 => f.C_SignMessage.unwrap()(s, p, n, null, 0, out, len),
            7 => f.C_SignMessageBegin.unwrap()(s, p, n),
            8 => f.C_SignMessageNext.unwrap()(s, p, n, null, 0, null, ptr::null_mut()),
            9 => f.C_SignMessageNext.unwrap()(s, p, n, null, 0, out, len),
            10 => f.C_VerifyMessage.unwrap()(s, p, n, null, 0, null, 0),
            11 => f.C_VerifyMessageBegin.unwrap()(s, p, n),
            12 => f.C_VerifyMessageNext.unwrap()(s, p, n, null, 0, null, 0),
            _ => unreachable!(),
        }
    }
}

/// Issue #89: what the provider sees of the parameter of a message call is the same
/// with and without the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn message_calls_give_the_provider_the_structure_of_the_classic_call() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let mut counter = [1_u8, 2, 3, 4];
    let mut nonce = [0x4E_u8; 12];
    let mut chacha = CK_CHACHA20_PARAMS {
        pBlockCounter: counter.as_mut_ptr(),
        blockCounterBits: 32,
        pNonce: nonce.as_mut_ptr(),
        ulNonceBits: 96,
    };
    let mut mac_len: CK_MAC_GENERAL_PARAMS = 16;
    // CKM_SHA256_HMAC has no parameter: the provider decides about the bytes.
    let mut bytes = [7_u8, 8, 9];
    let (chacha, mac_len, bytes) = (&raw mut chacha, &raw mut mac_len, &raw mut bytes);
    let parameters: [(_, CK_VOID_PTR, _); 3] = [
        (CKM_CHACHA20, chacha.cast(), std::mem::size_of::<CK_CHACHA20_PARAMS>()),
        (CKM_SHA256_HMAC_GENERAL, mac_len.cast(), std::mem::size_of::<CK_MAC_GENERAL_PARAMS>()),
        (CKM_SHA256_HMAC, bytes.cast(), 3),
    ];
    let functions = &harness.functions;
    for index in 0..MESSAGE_CALLS {
        let (init, parameters): (CK_C_EncryptInit, _) = match index {
            0..=2 => (functions.C_MessageEncryptInit, &parameters[..1]),
            3..=5 => (functions.C_MessageDecryptInit, &parameters[..1]),
            6..=9 => (functions.C_MessageSignInit, &parameters[1..]),
            _ => (functions.C_MessageVerifyInit, &parameters[1..]),
        };
        for &(mechanism, parameter, parameter_len) in parameters {
            let mut mechanism =
                CK_MECHANISM { mechanism, pParameter: ptr::null_mut(), ulParameterLen: 0 };
            let rv = unsafe { init.unwrap()(harness.session, &mut mechanism, harness.key) };
            assert_eq!(rv, CKR_OK, "init of case {index}");
            for (parameter, parameter_len) in [
                (parameter, parameter_len as CK_ULONG),
                (ptr::null_mut(), 0),
                (ptr::null_mut(), 1),
                (ptr::without_provenance_mut(1), 0),
            ] {
                let observe = |functions, session| {
                    let scenario = ExactOracleScenario { rv: CKR_OK as u64, ..Default::default() };
                    harness.scenario(scenario);
                    let (p, n) = (parameter, parameter_len);
                    let rv = unsafe { message_call(functions, session, index, p, n) };
                    let seen = harness.observation();
                    (
                        rv,
                        seen.calls,
                        seen.parameter_present,
                        seen.parameter_length,
                        seen.parameter_bytes,
                    )
                };
                let direct = observe(&harness.native, 1);
                assert_eq!((direct.0, direct.1), (CKR_OK, 1));
                let proxied = observe(functions, harness.session);
                assert_eq!(proxied, direct, "case {index}, length {parameter_len}");
            }
        }
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::message_calls_give_the_provider_the_structure_of_the_classic_call"
    );
}

/// PKCS#11 ignores `ivGenerator` and `ulIvFixedBits` when decrypting. Encryption uses
/// them, so there the proxy still refuses values it cannot interpret.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn message_decryption_forwards_an_ignored_generator_and_fixed_bits() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let functions = &harness.functions;
    let mut iv = [0x11_u8; 12];
    let mut tag = [0x22_u8; 16];
    for (generator, fixed_bits) in [(99, 0), (CKG_GENERATE_RANDOM, 97), (99, CK_ULONG::MAX)] {
        let mut parameter = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: 12,
            ulIvFixedBits: fixed_bits,
            ivGenerator: generator,
            pTag: tag.as_mut_ptr(),
            ulTagBits: 128,
        };
        let parameter_len = std::mem::size_of_val(&parameter) as CK_ULONG;
        let parameter: CK_VOID_PTR = (&raw mut parameter).cast();
        // One-shot, Begin and Next, as encryption and as decryption.
        for index in 0..6 {
            let encrypt = index < 3;
            let init = if encrypt {
                functions.C_MessageEncryptInit
            } else {
                functions.C_MessageDecryptInit
            };
            let mut mechanism = CK_MECHANISM {
                mechanism: CKM_AES_GCM,
                pParameter: ptr::null_mut(),
                ulParameterLen: 0,
            };
            let rv = unsafe { init.unwrap()(harness.session, &mut mechanism, harness.key) };
            assert_eq!(rv, CKR_OK, "init of case {index}");
            let observe = |functions, session| {
                harness.scenario(ExactOracleScenario { rv: CKR_OK as u64, ..Default::default() });
                let rv =
                    unsafe { message_call(functions, session, index, parameter, parameter_len) };
                let seen = harness.observation();
                (rv, seen.calls, seen.parameter_length, seen.parameter_bytes)
            };
            let proxied = observe(functions, harness.session);
            if encrypt {
                assert_eq!((proxied.0, proxied.1), (CKR_MECHANISM_PARAM_INVALID, 0));
            } else {
                let direct = observe(&harness.native, 1);
                assert_eq!((direct.0, direct.1), (CKR_OK, 1));
                assert_eq!(proxied, direct, "case {index}, {generator} and {fixed_bits}");
            }
        }
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::message_decryption_forwards_an_ignored_generator_and_fixed_bits"
    );
}

/// Programs put the header, the ciphertext and the tag of a message in one buffer. They
/// give its whole size as the output capacity. Offsets into that buffer, each case with
/// 4 bytes of input and a capacity of 40 from the output to the end.
struct SharedBufferCase {
    iv: usize,
    aad: usize,
    input: usize,
    output: usize,
    tag: usize,
    generator: CK_GENERATOR_FUNCTION,
    /// For encryption and for decryption.
    accepted: [bool; 2],
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn message_buffers_may_share_memory_that_the_call_does_not_write() {
    const SIZE: usize = 64;
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let case = |iv, aad, input, output, tag, generator, accepted| SharedBufferCase {
        iv,
        aad,
        input,
        output,
        tag,
        generator,
        accepted,
    };
    let (none, xor) = (CKG_NO_GENERATE, CKG_GENERATE_COUNTER_XOR);
    let cases = [
        // The tag is behind the output, without and with encryption in place.
        case(0, 12, 20, 24, 28, xor, [true, true]),
        case(0, 12, 24, 24, 28, xor, [true, true]),
        // The IV is in the additional data.
        case(2, 0, 24, 24, 28, none, [true, true]),
        case(2, 0, 24, 24, 28, xor, [false, true]),
        // The output overwrites the tag, a part of the input, or the IV.
        case(0, 12, 20, 24, 26, none, [false, false]),
        case(0, 12, 22, 24, 28, none, [false, false]),
        case(22, 0, 16, 24, 40, none, [false, false]),
    ];
    for (index, case) in cases.iter().enumerate() {
        for (encrypt, accepted) in [true, false].into_iter().zip(case.accepted) {
            let functions = &harness.functions;
            let init = if encrypt {
                functions.C_MessageEncryptInit
            } else {
                functions.C_MessageDecryptInit
            };
            let mut mechanism = CK_MECHANISM {
                mechanism: CKM_AES_GCM,
                pParameter: ptr::null_mut(),
                ulParameterLen: 0,
            };
            let rv = unsafe { init.unwrap()(harness.session, &mut mechanism, harness.key) };
            assert_eq!(rv, CKR_OK);
            let initial: [u8; SIZE] = std::array::from_fn(|index| index as u8);
            let call = |functions: &CK_FUNCTION_LIST_3_2, session| {
                let mut buffer = initial;
                let base = buffer.as_mut_ptr();
                let at = |offset| unsafe { base.add(offset) };
                let mut parameter = CK_GCM_MESSAGE_PARAMS {
                    pIv: at(case.iv),
                    ulIvLen: 12,
                    ulIvFixedBits: 0,
                    ivGenerator: case.generator,
                    pTag: at(case.tag),
                    ulTagBits: 128,
                };
                let parameter_len = std::mem::size_of_val(&parameter) as CK_ULONG;
                let mut length = (SIZE - case.output) as CK_ULONG;
                harness.scenario(ExactOracleScenario {
                    rv: CKR_OK as u64,
                    parameter_action: 1,
                    length_action: 1,
                    returned_length: 4,
                    output_action: 1,
                    ..Default::default()
                });
                let function =
                    if encrypt { functions.C_EncryptMessage } else { functions.C_DecryptMessage };
                let rv = unsafe {
                    function.unwrap()(
                        session,
                        (&raw mut parameter).cast(),
                        parameter_len,
                        at(case.aad),
                        8,
                        at(case.input),
                        4,
                        at(case.output),
                        &mut length,
                    )
                };
                (rv, harness.observation().calls, length, buffer)
            };
            let proxied = call(functions, harness.session);
            if accepted {
                let direct = call(&harness.native, 1);
                assert_eq!((direct.0, direct.1, direct.2), (CKR_OK, 1, 4));
                assert_ne!(direct.3, initial);
                assert_eq!(proxied, direct, "case {index}, encrypt {encrypt}");
            } else {
                let capacity = (SIZE - case.output) as CK_ULONG;
                let refused = (CKR_MECHANISM_PARAM_INVALID, 0, capacity, initial);
                assert_eq!(proxied, refused, "case {index}, encrypt {encrypt}");
            }
        }
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::message_buffers_may_share_memory_that_the_call_does_not_write"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn exact_auth_wrap_error_effects_use_typed_c2b_outputs() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let mut iv = [0x11u8; 16];
    let mut length = 77;
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: 16,
    };
    harness.scenario(ExactOracleScenario {
        rv: CKR_FUNCTION_FAILED as u64,
        length_action: 1,
        returned_length: 7,
        parameter_action: 1,
        ..Default::default()
    });
    let rv = unsafe {
        harness.functions.C_WrapKeyAuthenticated.unwrap()(
            harness.session,
            &mut mechanism,
            harness.key,
            harness.key,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut length,
        )
    };
    assert_eq!(harness.observation().calls, 1);
    assert_eq!(rv, CKR_FUNCTION_FAILED);
    assert_eq!(length, 7);
    assert_eq!(iv[0], 0x42);
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::exact_auth_wrap_error_effects_use_typed_c2b_outputs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn invalid_native_parameter_completion_suppresses_all_channels_and_clears_operation() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    for native_rv in [CKR_OK, CKR_FUNCTION_FAILED] {
        let mut mechanism =
            CK_MECHANISM { mechanism: CKM_AES_GCM, pParameter: ptr::null_mut(), ulParameterLen: 0 };
        unsafe {
            assert_eq!(
                harness.functions.C_MessageEncryptInit.unwrap()(
                    harness.session,
                    &mut mechanism,
                    harness.key
                ),
                CKR_OK
            )
        };
        let mut iv = [0x11u8; 12];
        let mut tag = [0xa5u8; 16];
        let mut output = [0xb6u8; 8];
        let mut length = 8;
        let mut parameter = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: 12,
            ulIvFixedBits: 0,
            ivGenerator: CKG_GENERATE_COUNTER_XOR,
            pTag: tag.as_mut_ptr(),
            ulTagBits: 128,
        };
        harness.scenario(ExactOracleScenario {
            rv: native_rv as u64,
            parameter_action: 2,
            length_action: 1,
            returned_length: 4,
            output_action: 1,
            ..Default::default()
        });
        let call = |parameter: &mut CK_GCM_MESSAGE_PARAMS,
                    output: &mut [u8; 8],
                    length: &mut CK_ULONG| unsafe {
            harness.functions.C_EncryptMessage.unwrap()(
                harness.session,
                (parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
                std::mem::size_of::<CK_GCM_MESSAGE_PARAMS>() as CK_ULONG,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                output.as_mut_ptr(),
                length,
            )
        };
        assert_eq!(call(&mut parameter, &mut output, &mut length), CKR_DEVICE_ERROR);
        assert_eq!(harness.observation().calls, 1);
        assert_eq!(length, 8);
        assert_eq!(output, [0xb6; 8]);
        assert_eq!(iv, [0x11; 12]);
        assert_eq!(tag, [0xa5; 16]);
        assert_eq!(parameter.ulTagBits, 128);
        assert_eq!(call(&mut parameter, &mut output, &mut length), CKR_OPERATION_NOT_INITIALIZED);
        assert_eq!(harness.observation().calls, 1);
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::invalid_native_parameter_completion_suppresses_all_channels_and_clears_operation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn exact_preprovider_rejections_leave_all_caller_outputs_untouched() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    let mut mechanism =
        CK_MECHANISM { mechanism: CKM_RSA_PKCS, pParameter: ptr::null_mut(), ulParameterLen: 0 };
    for valid_session in [false, true] {
        let mut output = [0xa5u8; 8];
        let mut length = 8;
        let mut key = 0x1234;
        harness.scenario(ExactOracleScenario {
            rv: CKR_FUNCTION_FAILED as u64,
            length_action: 1,
            returned_length: 7,
            handle_action: 1,
            ..Default::default()
        });
        let rv = unsafe {
            harness.functions.C_EncapsulateKey.unwrap()(
                if valid_session { harness.session } else { CK_SESSION_HANDLE::MAX },
                &mut mechanism,
                harness.key,
                ptr::null_mut(),
                0,
                output.as_mut_ptr(),
                &mut length,
                &mut key,
            )
        };
        assert_eq!(
            rv,
            if valid_session { CKR_FUNCTION_FAILED } else { CKR_SESSION_HANDLE_INVALID }
        );
        assert_eq!(length, if valid_session { 7 } else { 8 });
        assert_eq!(key, 0x1234);
        assert_eq!(output, [0xa5; 8]);
        assert_eq!(harness.observation().calls, u64::from(valid_session));
    }
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::exact_preprovider_rejections_leave_all_caller_outputs_untouched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit built shim and native oracle paths required"]
async fn exact_attribute_partial_errors_and_nested_bounds_roundtrip() {
    let _guard = LOCK.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    let harness = Harness::start().await;
    for rv in [
        CKR_OK,
        CKR_ATTRIBUTE_SENSITIVE,
        CKR_ATTRIBUTE_TYPE_INVALID,
        CKR_BUFFER_TOO_SMALL,
        CKR_FUNCTION_FAILED,
    ] {
        let mut value = [0xa5u8; 4];
        let mut attribute =
            CK_ATTRIBUTE { type_: CKA_LABEL, pValue: value.as_mut_ptr().cast(), ulValueLen: 4 };
        harness.scenario(ExactOracleScenario {
            rv: rv as u64,
            length_action: 1,
            returned_length: 4,
            output_action: 1,
            ..Default::default()
        });
        let returned = unsafe {
            harness.functions.C_GetAttributeValue.unwrap()(
                harness.session,
                harness.key,
                &mut attribute,
                1,
            )
        };
        assert_eq!(harness.observation().calls, 1);
        assert_eq!(returned, rv);
        assert_eq!(attribute.ulValueLen, 4);
        assert_eq!(
            value,
            if rv == CKR_FUNCTION_FAILED { [0xa5; 4] } else { [0x10, 0x20, 0x30, 0x40] }
        );
    }
    let mut sub_value = [0xa5u8; 4];
    let mut nested =
        CK_ATTRIBUTE { type_: 0x99, pValue: sub_value.as_mut_ptr().cast(), ulValueLen: 4 };
    let mut outer = CK_ATTRIBUTE {
        type_: CKA_WRAP_TEMPLATE,
        pValue: (&mut nested as *mut CK_ATTRIBUTE).cast(),
        ulValueLen: std::mem::size_of_val(&nested) as CK_ULONG,
    };
    harness.scenario(ExactOracleScenario {
        rv: CKR_BUFFER_TOO_SMALL as u64,
        parameter_action: 3,
        ..Default::default()
    });
    let rv = unsafe {
        harness.functions.C_GetAttributeValue.unwrap()(harness.session, harness.key, &mut outer, 1)
    };
    assert_eq!(rv, CKR_BUFFER_TOO_SMALL);
    assert_eq!(harness.observation().calls, 1);
    assert_eq!(outer.ulValueLen, 2 * std::mem::size_of_val(&nested) as CK_ULONG);
    assert_eq!(nested.type_, 0x99);
    assert_eq!(sub_value, [0xa5; 4]);
    harness.shutdown().await;
    println!(
        "native-contract-complete:loaded::exact_attribute_partial_errors_and_nested_bounds_roundtrip"
    );
}
#[path = "fix_round_one.rs"]
mod fix_round_one;

#[path = "../support/bounded_child.rs"]
mod cleanup_control_child;

/// Exercise the actual Harness success teardown with failing C function-table
/// entries, backend finalize, stop delivery and a panicking server task.
#[test]
fn cleanup_failures_withhold_completion_marker() {
    const SELECTOR: &str = "PKCS11_PROXY_TEST_CLEANUP_CONTROL";
    const MARKER: &str = "cleanup-control-completed";
    if let Ok(scenario) = std::env::var(SELECTOR) {
        unsafe extern "C" fn close(_: CK_SESSION_HANDLE) -> CK_RV {
            if std::env::var(SELECTOR).as_deref() == Ok("close") {
                CKR_DEVICE_ERROR
            } else {
                CKR_OK
            }
        }
        unsafe extern "C" fn finalize(_: CK_VOID_PTR) -> CK_RV {
            if std::env::var(SELECTOR).as_deref() == Ok("client-finalize") {
                CKR_DEVICE_ERROR
            } else {
                CKR_OK
            }
        }
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(
            async {
                let backend = Arc::new(MockBackend::default_test());
                backend.initialize().unwrap();
                if scenario == "backend-finalize" {
                    backend
                        .set_next_finalize_outcome(Err(pkcs11_proxy_ng_types::CkRv::DEVICE_ERROR));
                }
                let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
                // Keep a receiver live for the panic case: stop delivery succeeds,
                // so only inspecting the join can reject that server panic.
                let mut receiver = Some(stopped);
                if scenario == "stop" {
                    receiver.take();
                }
                let panic_server = scenario == "server-panic";
                let server = tokio::spawn(async move {
                    if panic_server {
                        panic!("induced server task panic");
                    }
                    std::future::pending::<()>().await;
                });
                if panic_server {
                    while !server.is_finished() {
                        tokio::task::yield_now().await;
                    }
                }
                let functions = CK_FUNCTION_LIST_3_2 {
                    C_CloseSession: Some(close),
                    C_Finalize: Some(finalize),
                    ..Default::default()
                };
                let harness = Harness {
                    functions,
                    native: Default::default(),
                    session: 1,
                    key: 0,
                    oracle: libloading::os::unix::Library::this().into(),
                    _shim: std::mem::ManuallyDrop::new(
                        libloading::os::unix::Library::this().into(),
                    ),
                    stop: Some(stop),
                    server: Some(server),
                    backend,
                    previous_endpoint: std::env::var_os("PKCS11_PROXY_ENDPOINT"),
                    teardown_done: false,
                };
                harness.shutdown().await;
                drop(receiver);
                println!("{MARKER}");
            },
        );
        return;
    }
    for scenario in ["ok", "close", "client-finalize", "backend-finalize", "stop", "server-panic"] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "loaded::cleanup_failures_withhold_completion_marker", "--nocapture"])
            .env(SELECTOR, scenario);
        let output = cleanup_control_child::BoundedChild::spawn(&mut command)
            .unwrap()
            .wait(Duration::from_secs(5))
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            output.status.success(),
            scenario == "ok",
            "scenario={scenario}, stdout={stdout}, stderr={:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(stdout.contains(MARKER), scenario == "ok", "scenario={scenario}");
    }
}
