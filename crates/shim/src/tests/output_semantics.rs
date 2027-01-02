use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use pkcs11_proxy_ng::server::context_manager::{ClientContextId, ContextManager};
use pkcs11_proxy_ng::server::grpc_service::Pkcs11ProxyService;
use pkcs11_proxy_ng::server::handle_map::VirtualHandle;
use pkcs11_proxy_ng_backend::{
    MockBackend, Pkcs11Backend,
    mock::{MockAbi, MockAttributeSlot, MockMessageLifecycleAction},
};
use pkcs11_proxy_ng_client::{DEFAULT_RPC_TIMEOUT, Pkcs11Client};
use pkcs11_proxy_ng_proto::Pkcs11ProxyServer;
use pkcs11_proxy_ng_proto::convert::message_params::MessageParameterShape;
use pkcs11_proxy_ng_types::{
    CkAttributeQuery, CkAttributeQueryResult, CkAttributeType, CkAttributeValue, CkInBuf,
    CkMechanismParams, CkMechanismType, CkObjectHandle, CkOutputBufferResult, CkOutputBufferSpec,
    CkParameterRoundtripResult, CkParameterRoundtripSpec, CkRv, CkSessionFlags, CkSlotId,
    GcmParams, InitTokenLabel, InterfaceCapabilities, InterfaceInfo, ParameterOutputFunction,
    PointerBytes, encode_native_ulong,
};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;

use super::*;

static TEST_DAEMON: OnceLock<TestDaemon> = OnceLock::new();
static TEST_DAEMON_LP64: OnceLock<TestDaemon> = OnceLock::new();
static TEST_DAEMON_ILP32: OnceLock<TestDaemon> = OnceLock::new();
static TEST_DAEMON_LLP64: OnceLock<TestDaemon> = OnceLock::new();
static TEST_DAEMON_ILP32_PACKED: OnceLock<TestDaemon> = OnceLock::new();
static TEST_DAEMON_FOREIGN_ENDIAN: OnceLock<TestDaemon> = OnceLock::new();

pub(super) struct TestDaemon {
    runtime: Runtime,
    pub(super) endpoint: String,
    pub(super) backend: Arc<MockBackend>,
    context_manager: Arc<ContextManager>,
    _shutdown: watch::Sender<bool>,
    /// Sign-init RPCs that reached the daemon's handler (Q04/F2):
    /// incremented at handler entry, before validation. Stays 0 when
    /// the shim refuses locally (no RPC emitted); reads 1 when the
    /// daemon rejects (the backend provider counter stays 0 in both).
    sign_init_entries: Arc<AtomicU64>,
}

impl TestDaemon {
    pub(super) fn shared() -> &'static Self {
        TEST_DAEMON.get_or_init(|| Self::start(MockAbi::host()))
    }

    /// A daemon whose MockBackend emulates the given ABI profile
    /// (ADR-0011): one in-process singleton per profile.
    pub(super) fn shared_with_abi(abi: MockAbi) -> &'static Self {
        match abi {
            MockAbi::Lp64 => TEST_DAEMON_LP64.get_or_init(|| Self::start(abi)),
            MockAbi::Ilp32 => TEST_DAEMON_ILP32.get_or_init(|| Self::start(abi)),
            MockAbi::Llp64 => TEST_DAEMON_LLP64.get_or_init(|| Self::start(abi)),
            MockAbi::Ilp32Packed => TEST_DAEMON_ILP32_PACKED.get_or_init(|| Self::start(abi)),
        }
    }

    /// A daemon whose backend ADVERTISES the byte order foreign to this
    /// host (D6 poison config): big-endian on LE hosts, little-endian on
    /// BE hosts — either way the client must refuse at `C_Initialize`.
    pub(super) fn shared_foreign_endian() -> &'static Self {
        let foreign = if cfg!(target_endian = "little") { 2 } else { 1 };
        TEST_DAEMON_FOREIGN_ENDIAN
            .get_or_init(|| Self::start_configured(MockAbi::host(), Some(foreign)))
    }

    /// An owned (non-singleton) daemon with a cold server discovery
    /// cache (T11): the fresh backend `Arc` is a cache key no prior
    /// probe could have stored, so the first probe deterministically
    /// reaches the backend instead of a shared-singleton cache hit.
    /// Assumes no (backend, payload) address reuse by a later `fresh()`
    /// within the 5 s cache TTL (a hit would surface loudly as a 15 s
    /// rendezvous timeout). Dropping it stops its server; the caller
    /// must restore the endpoint env + reconnect flag for later tests.
    pub(super) fn fresh() -> Self {
        Self::start(MockAbi::host())
    }

    fn start(abi: MockAbi) -> Self {
        Self::start_configured(abi, None)
    }

    /// An owned daemon advertising exactly `mechanisms` (R5/F1: CBC
    /// coverage needs AES_CBC in the slot list, while the shared
    /// fixture's 5-mechanism list is pinned by
    /// `mechanism_list_count_reflects_filtered_count`).
    pub(super) fn fresh_with_mechanisms(mechanisms: Vec<CkMechanismType>) -> Self {
        Self::start_configured_with_mechanisms(MockAbi::host(), None, mechanisms)
    }

    /// An owned daemon emulating `abi` and advertising exactly
    /// `mechanisms` (Q04: cross-ABI provider-attempt tests need both a
    /// foreign profile and PSS in the slot list, with a zeroed entry
    /// counter no shared singleton can offer).
    pub(super) fn fresh_with_abi_and_mechanisms(
        abi: MockAbi,
        mechanisms: Vec<CkMechanismType>,
    ) -> Self {
        Self::start_configured_with_mechanisms(abi, None, mechanisms)
    }

    /// An owned daemon with crafted discovery advertisements (Q04/F2):
    /// `ulong_size`/`advertised_order` override the emulated profile's
    /// own width/order verbatim — including values that contradict the
    /// profile ABI (daemon silences tag 10; probe stays OK) or are
    /// outright invalid (shim refuses the whole probe loudly).
    pub(super) fn fresh_crafted(
        abi: MockAbi,
        ulong_size: Option<u32>,
        advertised_order: Option<u32>,
        mechanisms: Vec<CkMechanismType>,
    ) -> Self {
        Self::start_full(abi, ulong_size, advertised_order, mechanisms)
    }

    /// Sign-init RPCs that reached this daemon's handler (Q04/F2 entry
    /// counter, before validation).
    pub(super) fn sign_init_entry_count(&self) -> u64 {
        self.sign_init_entries.load(Ordering::Relaxed)
    }

    fn start_configured(abi: MockAbi, advertised_order: Option<u32>) -> Self {
        Self::start_configured_with_mechanisms(
            abi,
            advertised_order,
            vec![
                CkMechanismType::SHA256,
                CkMechanismType::RSA_PKCS,
                CkMechanismType::AES_ECB,
                CkMechanismType::AES_GCM,
                CkMechanismType::AES_KEY_GEN,
            ],
        )
    }

    fn start_configured_with_mechanisms(
        abi: MockAbi,
        advertised_order: Option<u32>,
        mechanisms: Vec<CkMechanismType>,
    ) -> Self {
        Self::start_full(abi, None, advertised_order, mechanisms)
    }

    fn start_full(
        abi: MockAbi,
        ulong_size: Option<u32>,
        advertised_order: Option<u32>,
        mechanisms: Vec<CkMechanismType>,
    ) -> Self {
        let runtime = Runtime::new().expect("test runtime");
        let sign_init_entries = Arc::new(AtomicU64::new(0));
        let service_counter = sign_init_entries.clone();
        let (endpoint, backend, context_manager, shutdown) = runtime.block_on(async {
            let mut mock =
                MockBackend::new(vec![CkSlotId(0), CkSlotId(1)], mechanisms).with_abi(abi);
            if let Some(size) = ulong_size {
                mock = mock.with_ulong_size_advertisement(size);
            }
            if let Some(order) = advertised_order {
                mock = mock.with_byte_order_advertisement(order);
            }
            let backend = Arc::new(mock);
            backend.set_interface_capabilities(InterfaceCapabilities {
                interfaces: vec![
                    InterfaceInfo { version_major: 2, version_minor: 40, null_functions: vec![] },
                    InterfaceInfo { version_major: 3, version_minor: 0, null_functions: vec![] },
                    InterfaceInfo { version_major: 3, version_minor: 2, null_functions: vec![] },
                ],
            });
            let backend_trait: Arc<dyn Pkcs11Backend> = backend.clone();
            let context_manager = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
            context_manager.populate_slots(&backend_trait).await.expect("populate_slots");

            let service =
                Pkcs11ProxyService::insecure_for_tests(context_manager.clone(), backend_trait)
                    .with_sign_init_entry_counter(service_counter);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind test daemon");
            let addr = listener.local_addr().expect("local addr");
            let endpoint = format!("http://127.0.0.1:{}", addr.port());
            let incoming = TcpListenerStream::new(listener);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            tokio::spawn(async move {
                let _ = Server::builder()
                    .add_service(Pkcs11ProxyServer::new(service))
                    .serve_with_incoming_shutdown(incoming, async move {
                        let mut shutdown_rx = shutdown_rx;
                        let _ = shutdown_rx.changed().await;
                    })
                    .await;
            });

            tokio::time::sleep(Duration::from_millis(50)).await;
            (endpoint, backend, context_manager, shutdown_tx)
        });

        Self { runtime, endpoint, backend, context_manager, _shutdown: shutdown, sign_init_entries }
    }

    fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    /// Live daemon context ids (Q02 no-admission proof): sync DashMap
    /// read, no runtime hop needed.
    pub(super) fn live_context_ids(&self) -> Vec<ClientContextId> {
        self.context_manager.context_ids()
    }

    /// Live daemon context count (Q02 no-admission proof).
    pub(super) fn live_context_count(&self) -> usize {
        self.context_manager.context_count()
    }

    /// Cumulative daemon admissions (Q02 no-admission proof): monotonic,
    /// so an admit-then-cleanup sequence stays visible after the live
    /// set returns to baseline.
    pub(super) fn total_contexts_created(&self) -> u64 {
        self.context_manager.total_contexts_created()
    }

    /// Cumulative daemon removals (Q02 no-admission proof): finalize,
    /// lease eviction, capacity reclaim.
    pub(super) fn total_contexts_removed(&self) -> u64 {
        self.context_manager.total_contexts_removed()
    }
}

pub(super) struct ShimSession {
    pub(super) session: CK_SESSION_HANDLE,
    pub(super) slot_id: CK_SLOT_ID,
}

impl ShimSession {
    fn new() -> Self {
        let daemon = TestDaemon::shared();
        Self::with_endpoint(&daemon.endpoint)
    }

    pub(super) fn with_endpoint(endpoint: &str) -> Self {
        unsafe {
            std::env::set_var("PKCS11_PROXY_ENDPOINT", endpoint);
        }

        let init_rv = unsafe { dispatch::general::c_initialize(std::ptr::null_mut()) };
        assert_eq!(init_rv, CKR_OK as CK_RV, "C_Initialize");

        let mut slot_count = 0;
        let slot_count_rv = unsafe {
            dispatch::general::c_get_slot_list(CK_FALSE, std::ptr::null_mut(), &mut slot_count)
        };
        assert_eq!(slot_count_rv, CKR_OK as CK_RV, "C_GetSlotList(count)");
        assert!(slot_count > 0, "expected at least one slot");

        let mut slots = vec![0; slot_count as usize];
        let slot_list_rv = unsafe {
            dispatch::general::c_get_slot_list(CK_FALSE, slots.as_mut_ptr(), &mut slot_count)
        };
        assert_eq!(slot_list_rv, CKR_OK as CK_RV, "C_GetSlotList(data)");

        let mut session = CK_INVALID_HANDLE;
        let open_rv = unsafe {
            dispatch::general::c_open_session(
                slots[0],
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &mut session,
            )
        };
        assert_eq!(open_rv, CKR_OK as CK_RV, "C_OpenSession");

        Self { session, slot_id: slots[0] }
    }

    fn open_additional_session(&self) -> CK_SESSION_HANDLE {
        let mut session = CK_INVALID_HANDLE;
        let rv = unsafe {
            dispatch::general::c_open_session(
                self.slot_id,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &mut session,
            )
        };
        assert_eq!(rv, CKR_OK as CK_RV, "C_OpenSession(additional)");
        session
    }

    fn open_session_on_slot(&self, slot_id: CK_SLOT_ID) -> CK_SESSION_HANDLE {
        let mut session = CK_INVALID_HANDLE;
        let rv = unsafe {
            dispatch::general::c_open_session(
                slot_id,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &mut session,
            )
        };
        assert_eq!(rv, CKR_OK as CK_RV, "C_OpenSession(slot)");
        session
    }
}

impl Drop for ShimSession {
    fn drop(&mut self) {
        if self.session != CK_INVALID_HANDLE {
            let _ = unsafe { dispatch::general::c_close_session(self.session) };
        }
        let _ = unsafe { dispatch::general::c_finalize(std::ptr::null_mut()) };
    }
}

fn sha256_mechanism() -> CK_MECHANISM {
    CK_MECHANISM { mechanism: CKM_SHA256, pParameter: std::ptr::null_mut(), ulParameterLen: 0 }
}

fn rsa_pkcs_mechanism() -> CK_MECHANISM {
    CK_MECHANISM { mechanism: CKM_RSA_PKCS, pParameter: std::ptr::null_mut(), ulParameterLen: 0 }
}

/// SHA-256 digest length — the mechanism these digest tests initialize
/// with (`sha256_mechanism`). The mock now sizes digest output by
/// mechanism (mock::output_lengths), so the expectation follows suit.
const SHA256_DIGEST_LEN: usize = 32;

fn expected_mock_digest(data: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    pkcs11_proxy_ng_backend::mock::echo::echo_bytes("digest", &[data], SHA256_DIGEST_LEN)
        .try_into()
        .expect("SHA-256 length")
}

fn expected_mock_sign(data: &[u8]) -> [u8; 2] {
    pkcs11_proxy_ng_backend::mock::echo::echo_bytes("sign", &[data], 2).try_into().expect("2 bytes")
}

fn expected_mock_sign_final() -> [u8; 2] {
    pkcs11_proxy_ng_backend::mock::echo::echo_bytes("sign-final", &[], 2)
        .try_into()
        .expect("2 bytes")
}

fn expected_mock_digest_final() -> [u8; SHA256_DIGEST_LEN] {
    pkcs11_proxy_ng_backend::mock::echo::echo_bytes("digest-final", &[], SHA256_DIGEST_LEN)
        .try_into()
        .expect("SHA-256 length")
}

pub(super) fn create_object(session: CK_SESSION_HANDLE) -> CK_OBJECT_HANDLE {
    let mut object = CK_INVALID_HANDLE;
    let rv = unsafe {
        dispatch::general::c_create_object(session, std::ptr::null_mut(), 0, &mut object)
    };
    assert_eq!(rv, CKR_OK as CK_RV, "C_CreateObject");
    object
}

pub(super) fn backend_object_handle(
    daemon: &TestDaemon,
    object: CK_OBJECT_HANDLE,
) -> CkObjectHandle {
    daemon.block_on(async {
        let context_ids = daemon.context_manager.context_ids();
        assert_eq!(context_ids.len(), 1, "expected one active shim context");
        let backend_handle = daemon
            .context_manager
            .get_context(&context_ids[0], |ctx| {
                ctx.object_handles.resolve(VirtualHandle(object as _))
            })
            .await
            .flatten()
            .expect("backend object handle");
        CkObjectHandle(backend_handle.handle.0)
    })
}

/// The mock's state (2-byte prefix and operation) and what the daemon adds to seal it.
const MOCK_STATE_LEN: CK_ULONG = 3 + 28;

fn export_operation_state(
    session: CK_SESSION_HANDLE,
    expected_rv: CK_RV,
    expected_len: usize,
) -> Vec<u8> {
    let mut out = vec![0_u8; expected_len];
    let mut out_len = out.len() as CK_ULONG;
    let rv = unsafe {
        dispatch::general::c_get_operation_state(session, out.as_mut_ptr(), &mut out_len)
    };
    assert_eq!(rv, expected_rv, "C_GetOperationState(data)");
    out.truncate(out_len as usize);
    out
}

fn label_attr(buffer: Option<&mut [u8]>) -> CK_ATTRIBUTE {
    let (p_value, len) = match buffer {
        Some(bytes) => (bytes.as_mut_ptr() as CK_VOID_PTR, bytes.len() as CK_ULONG),
        None => (std::ptr::null_mut(), 0),
    };
    CK_ATTRIBUTE { type_: CKA_LABEL, pValue: p_value, ulValueLen: len }
}

#[test]
fn write_exact_output_rejects_value_larger_than_declared_buffer_without_copy() {
    let mut backing = [0xAA_u8; 4];
    let mut declared_len: CK_ULONG = 2;
    let spec =
        unsafe { dispatch::general::output_buffer_spec(backing.as_mut_ptr(), &mut declared_len) };
    let result = CkOutputBufferResult {
        ck_rv: CkRv::OK,
        returned_len: Some(4),
        value: Some(vec![1, 2, 3, 4].into()),
    };

    let rv = unsafe {
        dispatch::general::write_exact_output(
            &spec,
            &result,
            backing.as_mut_ptr(),
            &mut declared_len,
        )
    };

    assert_eq!(rv, CKR_DEVICE_ERROR as CK_RV);
    assert_eq!(declared_len, 2);
    assert_eq!(backing, [0xAA; 4]);
}

#[test]
fn write_exact_output_validates_all_effects_before_any_store() {
    let mut backing = [0xa5; 8];
    let mut length = 8;
    let spec = unsafe { dispatch::general::output_buffer_spec(backing.as_mut_ptr(), &mut length) };
    let result = CkOutputBufferResult {
        ck_rv: CkRv::OK,
        returned_len: Some(7),
        value: Some(vec![1; 4].into()),
    };
    let rv = unsafe {
        dispatch::general::write_exact_output(&spec, &result, backing.as_mut_ptr(), &mut length)
    };
    assert_eq!(rv, CKR_DEVICE_ERROR as CK_RV);
    assert_eq!(length, 8, "validation must precede all caller stores");
    assert_eq!(backing, [0xa5; 8]);
}

#[test]
fn write_exact_output_size_query_never_reads_incoming_length() {
    let mut length = std::mem::MaybeUninit::<CK_ULONG>::uninit();
    let spec =
        unsafe { dispatch::general::output_buffer_spec(std::ptr::null_mut(), length.as_mut_ptr()) };
    let result = CkOutputBufferResult { ck_rv: CkRv::OK, returned_len: Some(7), value: None };
    let rv = unsafe {
        dispatch::general::write_exact_output(
            &spec,
            &result,
            std::ptr::null_mut(),
            length.as_mut_ptr(),
        )
    };
    assert_eq!(rv, CKR_OK as CK_RV);
    assert_eq!(unsafe { length.assume_init() }, 7);
}

#[test]
fn write_exact_output_does_not_copy_value_on_buffer_too_small() {
    let mut backing = [0xAA_u8; 4];
    let mut declared_len: CK_ULONG = 2;
    let spec =
        unsafe { dispatch::general::output_buffer_spec(backing.as_mut_ptr(), &mut declared_len) };
    let result = CkOutputBufferResult {
        ck_rv: CkRv::BUFFER_TOO_SMALL,
        returned_len: Some(4),
        value: Some(vec![1, 2, 3, 4].into()),
    };

    let rv = unsafe {
        dispatch::general::write_exact_output(
            &spec,
            &result,
            backing.as_mut_ptr(),
            &mut declared_len,
        )
    };

    assert_eq!(rv, CKR_DEVICE_ERROR as CK_RV);
    assert_eq!(declared_len, 2);
    assert_eq!(backing, [0xAA; 4]);
}

#[test]
fn output_buffer_spec_classifies_all_three_pointer_shapes_without_reading_size_query_cell() {
    let mut length_sentinel: CK_ULONG = 0xA5A5;
    let size_query = unsafe {
        dispatch::general::output_buffer_spec(std::ptr::null_mut(), &mut length_sentinel)
    };
    assert_eq!(
        size_query,
        CkOutputBufferSpec { buffer_present: false, buffer_len: 0, length_pointer_null: false }
    );

    let mut output = 0_u8;
    let missing_length =
        unsafe { dispatch::general::output_buffer_spec(&mut output, std::ptr::null_mut()) };
    assert_eq!(
        missing_length,
        CkOutputBufferSpec { buffer_present: true, buffer_len: 0, length_pointer_null: true }
    );

    let mut capacity: CK_ULONG = 7;
    let data = unsafe { dispatch::general::output_buffer_spec(&mut output, &mut capacity) };
    assert_eq!(
        data,
        CkOutputBufferSpec { buffer_present: true, buffer_len: 7, length_pointer_null: false }
    );
}

#[test]
fn shim_get_attribute_value_size_query_returns_exact_length_without_copy() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    daemon.backend.set_attribute(
        backend_object_handle(daemon, object),
        CkAttributeType::LABEL,
        MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
    );

    let mut attr = label_attr(None);
    attr.ulValueLen = 99;
    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, object, &mut attr, 1) };
    assert_eq!(rv, CKR_OK as CK_RV);
    // E0793: CK_ATTRIBUTE is packed on Windows; assert on by-value copies.
    let ul_value_len = attr.ulValueLen;
    assert_eq!(ul_value_len, 3);
}

/// W1-C6-07: `C_LoginUser` must preserve caller-NULL pin/username as None
/// end to end (the `C_Login` convention), not flatten them to empty
/// slices. A protected-path login (NULL, 0) must arrive at the backend as
/// (None, None) while an explicit empty login arrives as (Some, Some) —
/// the two pointer classes stay distinguishable, exactly like `C_Login`.
#[test]
fn shim_login_user_null_vs_empty_presence_reaches_backend() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let observations_before = daemon.backend.login_user_presence_observations().len();

    // Protected-path login: NULL pin + NULL username.
    let null_rv = unsafe {
        dispatch::general::c_login_user(
            shim.session,
            CKU_USER,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            0,
        )
    };
    // Explicit-empty login: non-NULL pointers with zero length.
    let mut empty = [0u8; 1];
    let empty_rv = unsafe {
        dispatch::general::c_login_user(
            shim.session,
            CKU_USER,
            empty.as_mut_ptr(),
            0,
            empty.as_mut_ptr(),
            0,
        )
    };

    // Both fail PIN verification (the mock only accepts "1234"), but the
    // backend must observe distinct pointer-presence classes.
    assert_eq!(null_rv, CKR_PIN_INCORRECT as CK_RV);
    assert_eq!(empty_rv, CKR_PIN_INCORRECT as CK_RV);
    let fresh = &daemon.backend.login_user_presence_observations()[observations_before..];
    assert_eq!(
        fresh,
        &[(true, true), (false, false)],
        "NULL must arrive as (None, None), empty as (Some, Some)"
    );
}

/// FIX-1: `C_GetAttributeValue` must preserve caller-NULL template as
/// None end to end (the `C_Login`/`C_LoginUser` convention), not flatten
/// it to an empty query list. A (NULL, 0) call must arrive at the backend
/// as None while an explicit (non-NULL, 0) call arrives as Some — the two
/// pointer classes stay distinguishable, exactly like `C_FindObjectsInit`
/// (Wave 3.5 D2). Backends such as kryoptic answer ARGUMENTS_BAD for NULL
/// and OK for an empty template.
#[test]
fn shim_get_attribute_value_null_vs_empty_presence_reaches_backend() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    daemon.backend.set_attribute(
        backend_object_handle(daemon, object),
        CkAttributeType::LABEL,
        MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
    );
    let observations_before = daemon.backend.gav_exact_presence_observations().len();

    // Caller-NULL template with zero count.
    let null_rv = unsafe {
        dispatch::general::c_get_attribute_value(shim.session, object, std::ptr::null_mut(), 0)
    };
    // Explicit-empty template: non-NULL pointer with zero count.
    let mut empty = [0u8; 1];
    let empty_rv = unsafe {
        dispatch::general::c_get_attribute_value(
            shim.session,
            object,
            empty.as_mut_ptr() as CK_ATTRIBUTE_PTR,
            0,
        )
    };

    // The mock answers empty-equivalently for both (no NULL-distinguishing
    // quirk), but the backend must observe distinct presence classes.
    assert_eq!(null_rv, CKR_OK as CK_RV);
    assert_eq!(empty_rv, CKR_OK as CK_RV);
    let fresh = &daemon.backend.gav_exact_presence_observations()[observations_before..];
    assert_eq!(fresh, &[true, false], "NULL must arrive as None, empty as Some(&[])");
}

#[test]
fn shim_get_attribute_value_null_zero_reaches_empty_query_backend() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    daemon.backend.set_attribute(
        backend_object_handle(daemon, object),
        CkAttributeType::LABEL,
        MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
    );
    let calls_before = daemon.backend.attr_get_exact_call_count();

    let rv = unsafe {
        dispatch::general::c_get_attribute_value(shim.session, object, std::ptr::null_mut(), 0)
    };

    assert_eq!(rv, CKR_OK as CK_RV);
    assert_eq!(daemon.backend.attr_get_exact_call_count(), calls_before + 1);
}

#[test]
fn shim_get_attribute_value_exact_fit_copies_bytes() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    daemon.backend.set_attribute(
        backend_object_handle(daemon, object),
        CkAttributeType::LABEL,
        MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
    );

    let mut bytes = [0xAA_u8; 3];
    let mut attr = label_attr(Some(&mut bytes));
    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, object, &mut attr, 1) };
    assert_eq!(rv, CKR_OK as CK_RV);
    let ul_value_len = attr.ulValueLen;
    assert_eq!(ul_value_len, 3);
    assert_eq!(&bytes, b"key");
}

#[test]
fn shim_get_attribute_value_too_small_preserves_unavailable_information() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    daemon.backend.set_attribute(
        backend_object_handle(daemon, object),
        CkAttributeType::LABEL,
        MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
    );

    let mut bytes = [0xAA_u8; 2];
    let mut attr = label_attr(Some(&mut bytes));
    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, object, &mut attr, 1) };
    assert_eq!(rv, CKR_BUFFER_TOO_SMALL as CK_RV);
    let ul_value_len = attr.ulValueLen;
    assert_eq!(ul_value_len, CK_UNAVAILABLE_INFORMATION);
    assert_eq!(bytes, [0xAA, 0xAA]);
}

#[test]
fn shim_get_attribute_value_mixed_template_reflects_backend_semantics() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    let backend_object = backend_object_handle(daemon, object);
    daemon.backend.set_attribute(
        backend_object,
        CkAttributeType::LABEL,
        MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
    );
    daemon.backend.set_attribute(
        backend_object,
        CkAttributeType::VALUE,
        MockAttributeSlot::Sensitive,
    );
    daemon.backend.set_attribute(
        backend_object,
        CkAttributeType::MODULUS,
        MockAttributeSlot::InvalidType,
    );

    let mut label = [0_u8; 3];
    let mut template = [
        label_attr(Some(&mut label)),
        CK_ATTRIBUTE { type_: CKA_VALUE, pValue: std::ptr::null_mut(), ulValueLen: 0 },
        CK_ATTRIBUTE { type_: CKA_MODULUS, pValue: std::ptr::null_mut(), ulValueLen: 0 },
    ];

    let rv = unsafe {
        dispatch::general::c_get_attribute_value(
            shim.session,
            object,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
        )
    };
    assert_eq!(rv, CKR_ATTRIBUTE_SENSITIVE as CK_RV);
    assert_eq!(&label, b"key");
    let (len0, len1, len2) =
        (template[0].ulValueLen, template[1].ulValueLen, template[2].ulValueLen);
    assert_eq!(len0, 3);
    assert_eq!(len1, CK_UNAVAILABLE_INFORMATION);
    assert_eq!(len2, CK_UNAVAILABLE_INFORMATION);
}

#[test]
fn shim_get_attribute_value_preserves_fatal_server_rv_when_results_are_empty() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    let mut attr = label_attr(None);
    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, 999_999, &mut attr, 1) };
    assert_eq!(rv, CKR_OBJECT_HANDLE_INVALID as CK_RV);
}

#[test]
fn raw_client_size_query_returns_length_without_bytes() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client
            .get_slot_list(false)
            .await
            .expect("C_GetSlotList")
            .into_iter()
            .next()
            .expect("slot");
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let object = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        daemon.backend.set_attribute(
            object,
            CkAttributeType::LABEL,
            MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
        );

        let (rv, results) = client
            .get_attribute_value_exact(
                session,
                object,
                Some(&[CkAttributeQuery {
                    attr_type: CkAttributeType::LABEL,
                    buffer_present: false,
                    buffer_len: 9,
                    nested: None,
                }]),
            )
            .await
            .expect("GetAttributeValueExact RPC");

        assert_eq!(rv, CkRv::OK);
        assert_eq!(
            results,
            vec![CkAttributeQueryResult {
                apply_returned_len: true,
                apply_type: false,
                attr_type: CkAttributeType::LABEL,
                returned_len: 3,
                value: None,
                ck_rv: None,
                nested: None,
            }]
        );

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn raw_client_too_small_query_preserves_backend_returned_length() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let object = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        daemon.backend.set_attribute(
            object,
            CkAttributeType::LABEL,
            MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
        );

        let (rv, results) = client
            .get_attribute_value_exact(
                session,
                object,
                Some(&[CkAttributeQuery {
                    attr_type: CkAttributeType::LABEL,
                    buffer_present: true,
                    buffer_len: 2,
                    nested: None,
                }]),
            )
            .await
            .expect("GetAttributeValueExact RPC");

        assert_eq!(rv, CkRv::BUFFER_TOO_SMALL);
        assert_eq!(
            results,
            vec![CkAttributeQueryResult {
                apply_returned_len: true,
                apply_type: false,
                attr_type: CkAttributeType::LABEL,
                returned_len: u64::MAX,
                value: None,
                ck_rv: Some(CkRv::BUFFER_TOO_SMALL),
                nested: None,
            }]
        );

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn raw_client_exact_fit_query_returns_backend_bytes() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let object = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        daemon.backend.set_attribute(
            object,
            CkAttributeType::LABEL,
            MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
        );

        let (rv, results) = client
            .get_attribute_value_exact(
                session,
                object,
                Some(&[CkAttributeQuery {
                    attr_type: CkAttributeType::LABEL,
                    buffer_present: true,
                    buffer_len: 3,
                    nested: None,
                }]),
            )
            .await
            .expect("GetAttributeValueExact RPC");

        assert_eq!(rv, CkRv::OK);
        assert_eq!(
            results,
            vec![CkAttributeQueryResult {
                apply_returned_len: true,
                apply_type: false,
                attr_type: CkAttributeType::LABEL,
                returned_len: 3,
                value: Some(b"key".to_vec().into()),
                ck_rv: None,
                nested: None,
            }]
        );

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn raw_client_mixed_sensitive_and_invalid_preserves_per_attribute_status() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let object = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        daemon.backend.set_attribute(
            object,
            CkAttributeType::LABEL,
            MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
        );
        daemon.backend.set_attribute(object, CkAttributeType::VALUE, MockAttributeSlot::Sensitive);
        daemon.backend.set_attribute(
            object,
            CkAttributeType::MODULUS,
            MockAttributeSlot::InvalidType,
        );

        let (rv, results) = client
            .get_attribute_value_exact(
                session,
                object,
                Some(&[
                    CkAttributeQuery {
                        attr_type: CkAttributeType::LABEL,
                        buffer_present: false,
                        buffer_len: 0,
                        nested: None,
                    },
                    CkAttributeQuery {
                        attr_type: CkAttributeType::VALUE,
                        buffer_present: false,
                        buffer_len: 0,
                        nested: None,
                    },
                    CkAttributeQuery {
                        attr_type: CkAttributeType::MODULUS,
                        buffer_present: false,
                        buffer_len: 0,
                        nested: None,
                    },
                ]),
            )
            .await
            .expect("GetAttributeValueExact RPC");

        assert_eq!(rv, CkRv::ATTRIBUTE_SENSITIVE);
        assert_eq!(
            results,
            vec![
                CkAttributeQueryResult {
                    apply_returned_len: true,
                    apply_type: false,
                    attr_type: CkAttributeType::LABEL,
                    returned_len: 3,
                    value: None,
                    ck_rv: None,
                    nested: None,
                },
                CkAttributeQueryResult {
                    apply_returned_len: true,
                    apply_type: false,
                    attr_type: CkAttributeType::VALUE,
                    returned_len: u64::MAX,
                    value: None,
                    ck_rv: Some(CkRv::ATTRIBUTE_SENSITIVE),
                    nested: None,
                },
                CkAttributeQueryResult {
                    apply_returned_len: true,
                    apply_type: false,
                    attr_type: CkAttributeType::MODULUS,
                    returned_len: u64::MAX,
                    value: None,
                    ck_rv: Some(CkRv::ATTRIBUTE_TYPE_INVALID),
                    nested: None,
                },
            ]
        );

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn legacy_client_size_query_does_not_synthesize_attribute_bytes() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client
            .get_slot_list(false)
            .await
            .expect("C_GetSlotList")
            .into_iter()
            .next()
            .expect("slot");
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let object = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        daemon.backend.set_attribute(
            object,
            CkAttributeType::LABEL,
            MockAttributeSlot::Value(CkAttributeValue::String("key".into())),
        );

        let (rv, attrs) = client
            .get_attribute_value(
                session,
                object,
                &[pkcs11_proxy_ng_types::CkAttribute {
                    attr_type: CkAttributeType::LABEL,
                    value: None,
                }],
            )
            .await
            .expect("GetAttributeValue RPC");

        assert_eq!(rv, CkRv::OK);
        assert_eq!(attrs.len(), 1);
        assert!(attrs[0].value.is_none());

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn cached_size_query_result_is_not_reused_after_digest_reinit() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut mechanism = sha256_mechanism();

    let init_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV);

    let first = b"a";
    let mut first_len = 0;
    let first_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            first.as_ptr() as CK_BYTE_PTR,
            first.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut first_len,
        )
    };
    assert_eq!(first_rv, CKR_OK as CK_RV);
    assert_eq!(first_len as usize, SHA256_DIGEST_LEN);

    let mut first_out = [0_u8; SHA256_DIGEST_LEN];
    let mut first_out_len = first_out.len() as CK_ULONG;
    let first_data_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            first.as_ptr() as CK_BYTE_PTR,
            first.len() as CK_ULONG,
            first_out.as_mut_ptr(),
            &mut first_out_len,
        )
    };
    assert_eq!(first_data_rv, CKR_OK as CK_RV);

    let reinit_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(reinit_rv, CKR_OK as CK_RV);

    let second = b"bb";
    let mut out = [0_u8; SHA256_DIGEST_LEN];
    let mut out_len = out.len() as CK_ULONG;
    let second_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            second.as_ptr() as CK_BYTE_PTR,
            second.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    assert_eq!(second_rv, CKR_OK as CK_RV);
    assert_eq!(out_len, out.len() as CK_ULONG);
    assert_eq!(out, expected_mock_digest(second));
}

#[test]
fn digest_init_null_mechanism_cancels_active_digest_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut mechanism = sha256_mechanism();

    let init_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_DigestInit");

    let update_rv = unsafe {
        dispatch::general::c_digest_update(
            shim.session,
            b"cancel-me".as_ptr() as CK_BYTE_PTR,
            b"cancel-me".len() as CK_ULONG,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_DigestUpdate");

    let cancel_rv = unsafe { dispatch::general::c_digest_init(shim.session, std::ptr::null_mut()) };
    assert_eq!(cancel_rv, CKR_OK as CK_RV, "C_DigestInit(NULL_PTR)");

    let mut out = [0_u8; SHA256_DIGEST_LEN];
    let mut out_len = out.len() as CK_ULONG;
    let final_rv =
        unsafe { dispatch::general::c_digest_final(shim.session, out.as_mut_ptr(), &mut out_len) };
    assert_eq!(
        final_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "C_DigestFinal after NULL init cancellation"
    );

    let reinit_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(reinit_rv, CKR_OK as CK_RV, "C_DigestInit after cancellation");
}

#[test]
fn finalize_clears_message_operation_shapes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut mechanism = sha256_mechanism();

    let init_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV);

    let data = b"cache me";
    let mut len = 0;
    let digest_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    assert_eq!(digest_rv, CKR_OK as CK_RV);

    set_test_message_shape(
        shim.session,
        state::MessageOperation::Encrypt,
        MessageParameterShape::Gcm,
    );

    let finalize_rv = unsafe { dispatch::general::c_finalize(std::ptr::null_mut()) };
    assert_eq!(finalize_rv, CKR_OK as CK_RV);

    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        None,
        "finalize must evict message-operation shapes",
    );

    std::mem::forget(shim);
}

#[test]
fn close_all_sessions_evicts_only_target_slot_state() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();

    let mut slot_count = 0;
    let count_rv = unsafe {
        dispatch::general::c_get_slot_list(CK_FALSE, std::ptr::null_mut(), &mut slot_count)
    };
    assert_eq!(count_rv, CKR_OK as CK_RV);
    assert!(slot_count >= 2, "test daemon should expose two slots");

    let mut slots = vec![0; slot_count as usize];
    let list_rv = unsafe {
        dispatch::general::c_get_slot_list(CK_FALSE, slots.as_mut_ptr(), &mut slot_count)
    };
    assert_eq!(list_rv, CKR_OK as CK_RV);

    let target_slot = slots[0];
    let other_slot = slots[1];
    let target_session = shim.open_session_on_slot(target_slot);
    let other_session = shim.open_session_on_slot(other_slot);

    set_test_message_shape(
        target_session,
        state::MessageOperation::Encrypt,
        MessageParameterShape::Gcm,
    );
    set_test_message_shape(
        other_session,
        state::MessageOperation::Encrypt,
        MessageParameterShape::Ccm,
    );

    let close_all_rv = unsafe { dispatch::general::c_close_all_sessions(target_slot) };
    assert_eq!(close_all_rv, CKR_OK as CK_RV);

    assert_eq!(
        test_message_shape(target_session, state::MessageOperation::Encrypt),
        None,
        "close-all must evict shapes for the target slot",
    );
    assert_eq!(
        test_message_shape(other_session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Ccm),
        "close-all must preserve shapes for another slot",
    );
    assert!(
        state::is_session_known(other_session),
        "close-all must preserve session ownership for another slot",
    );

    let mut info = std::mem::MaybeUninit::uninit();
    let stale_rv =
        unsafe { dispatch::general::c_get_session_info(target_session, info.as_mut_ptr()) };
    assert_eq!(stale_rv, CKR_SESSION_HANDLE_INVALID as CK_RV);

    let other_close_rv = unsafe { dispatch::general::c_close_session(other_session) };
    assert_eq!(other_close_rv, CKR_OK as CK_RV);
}

#[test]
fn failed_close_session_preserves_shape_until_terminal_close() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();

    set_test_message_shape(session, state::MessageOperation::Encrypt, MessageParameterShape::Gcm);

    let daemon = TestDaemon::shared();
    daemon.backend.inject_close_error(CkRv::FUNCTION_FAILED);
    let failed_rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_error();
    assert_eq!(failed_rv, CKR_FUNCTION_FAILED as CK_RV);

    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a decoded transient close failure must preserve authoritative shape state",
    );

    // The transient failure kept the handle valid (M3), so a retry succeeds.
    let retry_rv = unsafe { dispatch::general::c_close_session(session) };
    assert_eq!(retry_rv, CKR_OK as CK_RV);
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        None,
        "a terminal close must evict authoritative shape state",
    );
}

#[test]
fn failed_close_all_sessions_still_evicts_slot_session_caches() {
    let _guard = shim_state_test_guard();
    let _shim = ShimSession::new();

    let unknown_slot: CK_SLOT_ID = 999;
    let phantom_session: CK_SESSION_HANDLE = 0xDEAD_BEEF;
    state::remember_session_slot(phantom_session, unknown_slot);

    let close_all_rv = unsafe { dispatch::general::c_close_all_sessions(unknown_slot) };
    assert_ne!(close_all_rv, CKR_OK as CK_RV);

    // Q01 settled-eviction contract: an unknown slot proves no server-side
    // session can exist, so the slot's local state is dropped even though
    // the call failed (decoded failures that leave survivors possible
    // retain instead — see
    // `correctness_close_all_transient_failure_preserves_live_session`).
    assert!(
        !state::is_session_known(phantom_session),
        "close-all must forget the slot's sessions when the slot is unknown"
    );
}

fn set_test_message_shape(
    session: CK_SESSION_HANDLE,
    operation: state::MessageOperation,
    shape: MessageParameterShape,
) {
    state::message_operation_state(session, operation)
        .lock()
        .expect("message-operation state lock")
        .shape = Some(shape);
}

fn test_message_shape(
    session: CK_SESSION_HANDLE,
    operation: state::MessageOperation,
) -> Option<MessageParameterShape> {
    state::message_operation_state(session, operation)
        .lock()
        .expect("message-operation state lock")
        .shape
}

/// Replace the shim's process-global per-RPC deadline (Q01 round-4
/// deadline tests). Effective immediately; callers restore
/// `DEFAULT_RPC_TIMEOUT` right after the deadline-shaped call so no
/// later test inherits a short deadline.
fn set_shim_rpc_timeout(timeout: Duration) {
    state::runtime().block_on(async {
        state::client().lock().await.set_rpc_timeout(timeout);
    });
}

/// Poll `C_GetSessionInfo` until it answers `want` or `deadline`
/// passes. `C_GetSessionInfo` neither reconciles nor evicts, so the
/// poll observes late settlement without settling suspicion itself.
fn poll_session_info_rv(session: CK_SESSION_HANDLE, want: CK_RV, deadline: Duration) -> CK_RV {
    let start = Instant::now();
    loop {
        let mut info = std::mem::MaybeUninit::<CK_SESSION_INFO>::uninit();
        let rv = unsafe { dispatch::general::c_get_session_info(session, info.as_mut_ptr()) };
        if rv == want || start.elapsed() > deadline {
            return rv;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A deterministically locally-rejected Init (bad GCM parameter length,
/// mirroring the Q01-P2 partial-batch pin): `read_mechanism_for_transport`
/// fails before any key resolution, so the key stays `CK_INVALID_HANDLE`
/// and a suspect session probes the daemon for native error precedence.
fn invalid_encrypt_init_rv(session: CK_SESSION_HANDLE) -> CK_RV {
    let mut bad_iv = [0xAA_u8; 12];
    let bad_gcm = CK_GCM_PARAMS {
        pIv: bad_iv.as_mut_ptr(),
        ulIvLen: bad_iv.len() as CK_ULONG,
        ulIvBits: 96,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    let mut bad_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: &bad_gcm as *const _ as CK_VOID_PTR,
        ulParameterLen: 1,
    };
    unsafe { dispatch::general::c_encrypt_init(session, &mut bad_mechanism, CK_INVALID_HANDLE) }
}

#[test]
fn message_encrypt_decrypt_final_require_and_clear_only_their_active_shape() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);

    for (operation, init_call, final_call) in [
        (
            state::MessageOperation::Encrypt,
            dispatch::general::c_message_encrypt_init
                as unsafe extern "C" fn(
                    CK_SESSION_HANDLE,
                    CK_MECHANISM_PTR,
                    CK_OBJECT_HANDLE,
                ) -> CK_RV,
            dispatch::general::c_message_encrypt_final
                as unsafe extern "C" fn(CK_SESSION_HANDLE) -> CK_RV,
        ),
        (
            state::MessageOperation::Decrypt,
            dispatch::general::c_message_decrypt_init
                as unsafe extern "C" fn(
                    CK_SESSION_HANDLE,
                    CK_MECHANISM_PTR,
                    CK_OBJECT_HANDLE,
                ) -> CK_RV,
            dispatch::general::c_message_decrypt_final
                as unsafe extern "C" fn(CK_SESSION_HANDLE) -> CK_RV,
        ),
    ] {
        assert_eq!(
            unsafe { final_call(shim.session) },
            CKR_OPERATION_NOT_INITIALIZED as CK_RV,
            "MessageFinal must reject a missing authoritative operation shape",
        );

        let mut mechanism = aes_ecb_mechanism();
        assert_eq!(unsafe { init_call(shim.session, &mut mechanism, key) }, CKR_OK as CK_RV);
        assert_eq!(
            test_message_shape(shim.session, operation),
            Some(MessageParameterShape::Unmodeled),
        );
        assert_eq!(unsafe { final_call(shim.session) }, CKR_OK as CK_RV);
        assert_eq!(
            test_message_shape(shim.session, operation),
            None,
            "successful MessageFinal must clear its authoritative operation shape",
        );
    }
}

#[test]
fn message_op_state_poison_recovers_without_bricking_session() {
    // W1-C6-11: a poisoned op-state lock must recover via the into_inner
    // pattern (the OPERATION_NOT_INITIALIZED below proves the final path
    // ran), not panic to GENERAL_ERROR and brick the session+op.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();

    let op = state::message_operation_state(shim.session, state::MessageOperation::Encrypt);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = op.lock().unwrap();
        panic!("poison the message op-state mutex");
    }));
    assert!(op.is_poisoned(), "setup: op-state mutex must be poisoned");

    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_final(shim.session) },
        CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "poisoned op-state lock must recover, not panic",
    );

    // The session is not bricked: the cancel path still runs end to end.
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, std::ptr::null_mut(), 0) },
        CKR_OK as CK_RV,
        "session must stay usable after op-state poison",
    );
}

#[test]
fn malformed_post_provider_ack_returns_device_error_and_clears_shim_shape() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut iv = [0x11_u8; 12];
    let mut tag = [0_u8; 16];
    let mut parameter = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 96,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
        ulParameterLen: std::mem::size_of_val(&parameter) as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
    );

    let daemon = TestDaemon::shared();
    let provider_len = std::mem::size_of::<CK_GCM_MESSAGE_PARAMS>() as u64;
    daemon.backend.set_next_message_parameter_ack(CkParameterRoundtripResult {
        ck_rv: CkRv::OK,
        returned_len: provider_len + 1,
        value: Some(Vec::new().into()),
    });
    let calls_before = daemon.backend.message_parameter_call_count();
    let input = [0x22_u8; 8];
    let mut output = [0xA5_u8; 8];
    let mut output_len = output.len() as CK_ULONG;
    let rv = unsafe {
        dispatch::general::c_encrypt_message(
            shim.session,
            (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
            std::mem::size_of_val(&parameter) as CK_ULONG,
            std::ptr::null_mut(),
            0,
            input.as_ptr() as CK_BYTE_PTR,
            input.len() as CK_ULONG,
            output.as_mut_ptr(),
            &mut output_len,
        )
    };

    // W1-L3-05: DEVICE_ERROR is the unified exact-output violation RV.
    assert_eq!(rv, CKR_DEVICE_ERROR as CK_RV);
    assert_eq!(daemon.backend.message_parameter_call_count(), calls_before + 1);
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        None,
        "post-provider acknowledgement ambiguity must clear local authoritative state",
    );
    assert_eq!(output, [0xA5; 8], "malformed response must not write main output");
    assert_eq!(output_len, 8, "malformed response must not write output length");
    assert_eq!(iv, [0x11; 12], "malformed response must not write embedded IV");
    assert_eq!(tag, [0; 16], "malformed response must not write embedded tag");
}

/// Issues #37 and #89: a struct-carrying message init (CK_CHACHA20_PARAMS)
/// is sent field by field, and the provider answers it. The image must never
/// travel message-opaque (stale client pointers segfault the daemon).
#[test]
fn message_encrypt_init_sends_pointer_struct_typed_never_as_an_image() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let daemon = TestDaemon::shared();
    let lifecycle_before = daemon.backend.message_lifecycle_call_count();
    let contract_before = daemon.backend.message_init_contract_call_count();
    let key = create_object(shim.session);
    let mut counter = [0u8; 4];
    let mut nonce = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut parameter = CK_CHACHA20_PARAMS {
        pBlockCounter: counter.as_mut_ptr(),
        blockCounterBits: 32,
        pNonce: nonce.as_mut_ptr(),
        ulNonceBits: 96,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_CHACHA20,
        pParameter: (&mut parameter as *mut CK_CHACHA20_PARAMS).cast(),
        ulParameterLen: std::mem::size_of_val(&parameter) as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_MECHANISM_INVALID as CK_RV,
        "the provider's own answer: it has no message encryption for this mechanism",
    );
    assert_eq!(test_message_shape(shim.session, state::MessageOperation::Encrypt), None);
    assert_eq!(daemon.backend.message_lifecycle_call_count(), lifecycle_before + 1);
    // The opaque path is the contract call. It was not used.
    assert_eq!(daemon.backend.message_init_contract_call_count(), contract_before);
}

/// Issue #89: an application may start such an operation without a parameter
/// and give the structure with each message.
#[test]
fn message_encrypt_init_forwards_an_empty_parameter_of_a_pointer_struct_mechanism() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let daemon = TestDaemon::shared();
    let contract_before = daemon.backend.message_init_contract_call_count();
    let key = create_object(shim.session);
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_CHACHA20,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    daemon.backend.set_next_message_lifecycle_action(MockMessageLifecycleAction::Return(CkRv::OK));
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Classic { mechanism: CkMechanismType::CHACHA20.0 }),
    );
    assert_eq!(daemon.backend.message_init_contract_call_count(), contract_before + 1);
}

/// Issue #89: every message call takes the structure of the classic call. The
/// provider gets its values, never the caller's addresses.
#[test]
fn every_message_call_sends_the_structure_of_the_classic_call_typed() {
    use dispatch::general::*;
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let daemon = TestDaemon::shared();
    let session = shim.session;
    let key = create_object(session);

    let mut counter = [0xC0_u8; 4];
    let mut nonce = [0x0E_u8; 12];
    let mut chacha = CK_CHACHA20_PARAMS {
        pBlockCounter: counter.as_mut_ptr(),
        blockCounterBits: 32,
        pNonce: nonce.as_mut_ptr(),
        ulNonceBits: 96,
    };
    let chacha_ptr: *mut std::ffi::c_void = (&mut chacha as *mut CK_CHACHA20_PARAMS).cast();
    let chacha_len = std::mem::size_of_val(&chacha) as CK_ULONG;
    // A parameter with a key handle and data of its own.
    let mut seed = [0x5E_u8; 8];
    let mut kip = CK_KIP_PARAMS {
        pMechanism: std::ptr::null_mut(),
        hKey: key,
        pSeed: seed.as_mut_ptr(),
        ulSeedLen: seed.len() as CK_ULONG,
    };
    let kip_ptr: *mut std::ffi::c_void = (&mut kip as *mut CK_KIP_PARAMS).cast();
    let kip_len = std::mem::size_of_val(&kip) as CK_ULONG;
    let mut aad = [0xAA_u8; 3];
    let mut data = [0x22_u8; 2];
    let mut output = [0_u8; 64];

    type InitFn =
        unsafe extern "C" fn(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) -> CK_RV;
    for (init, mechanism) in [
        (c_message_encrypt_init as InitFn, CKM_CHACHA20),
        (c_message_decrypt_init as InitFn, CKM_CHACHA20),
        (c_message_sign_init as InitFn, CKM_KIP_MAC),
        (c_message_verify_init as InitFn, CKM_KIP_MAC),
    ] {
        let mut mechanism =
            CK_MECHANISM { mechanism, pParameter: std::ptr::null_mut(), ulParameterLen: 0 };
        daemon
            .backend
            .set_next_message_lifecycle_action(MockMessageLifecycleAction::Return(CkRv::OK));
        assert_eq!(unsafe { init(session, &mut mechanism, key) }, CKR_OK as CK_RV);
    }

    let (a, a_len) = (aad.as_mut_ptr(), aad.len() as CK_ULONG);
    let (d, d_len) = (data.as_mut_ptr(), data.len() as CK_ULONG);
    let o = output.as_mut_ptr();
    let mut recorded = daemon.backend.classic_message_parameters().len();
    macro_rules! call {
        ($name:literal, $call:expr) => {{
            let rv = unsafe { $call };
            let parameters = daemon.backend.classic_message_parameters();
            assert_eq!(parameters.len(), recorded + 1, "{} rv={rv:#x}", $name);
            recorded += 1;
            (rv, parameters.last().unwrap().clone())
        }};
    }
    for encrypt in [true, false] {
        let (one_shot, begin, next) = if encrypt {
            (
                c_encrypt_message as CryptFn,
                c_encrypt_message_begin as BeginFn,
                c_encrypt_message_next as NextFn,
            )
        } else {
            (
                c_decrypt_message as CryptFn,
                c_decrypt_message_begin as BeginFn,
                c_decrypt_message_next as NextFn,
            )
        };
        let mut len = output.len() as CK_ULONG;
        let results = [
            call!(
                "one-shot",
                one_shot(session, chacha_ptr, chacha_len, a, a_len, d, d_len, o, &mut len)
            ),
            call!("begin", begin(session, chacha_ptr, chacha_len, a, a_len)),
            call!("next", {
                len = output.len() as CK_ULONG;
                next(session, chacha_ptr, chacha_len, d, d_len, o, &mut len, CKF_END_OF_MESSAGE)
            }),
        ];
        for (rv, parameter) in results {
            assert_eq!(rv, CKR_OK as CK_RV, "encrypt={encrypt}");
            assert_eq!(parameter.mechanism_type, CkMechanismType::CHACHA20);
            let Some(CkMechanismParams::ChaCha20(parameter)) = parameter.params else {
                panic!("a typed structure: {parameter:?}");
            };
            assert_eq!(parameter.block_counter_presence, PointerBytes::present_copy(&counter));
            assert_eq!(parameter.nonce_presence, PointerBytes::present_copy(&nonce));
        }
    }

    let backend_key = backend_object_handle(daemon, key);
    let null = std::ptr::null_mut();
    let mut len = output.len() as CK_ULONG;
    let results = [
        call!("sign", c_sign_message(session, kip_ptr, kip_len, d, d_len, o, &mut len)),
        call!("sign begin", c_sign_message_begin(session, kip_ptr, kip_len)),
        call!(
            "sign feed",
            c_sign_message_next(session, kip_ptr, kip_len, d, d_len, null, std::ptr::null_mut())
        ),
        call!("sign end", {
            len = output.len() as CK_ULONG;
            c_sign_message_next(session, kip_ptr, kip_len, d, d_len, o, &mut len)
        }),
        call!("verify", c_verify_message(session, kip_ptr, kip_len, d, d_len, d, d_len)),
        call!("verify begin", c_verify_message_begin(session, kip_ptr, kip_len)),
        call!("verify feed", c_verify_message_next(session, kip_ptr, kip_len, d, d_len, null, 0)),
        call!("verify end", c_verify_message_next(session, kip_ptr, kip_len, d, d_len, d, d_len)),
    ];
    for (rv, parameter) in results {
        assert_ne!(rv, CKR_MECHANISM_PARAM_INVALID as CK_RV);
        assert_eq!(parameter.mechanism_type, CkMechanismType::KIP_MAC);
        let Some(CkMechanismParams::Kip(parameter)) = parameter.params else {
            panic!("a typed structure: {parameter:?}");
        };
        assert_eq!(parameter.key_handle, backend_key, "the provider's handle");
        assert_eq!(parameter.seed_presence, PointerBytes::present_copy(&seed));
    }

    // A handle that does not belong to the application, and bytes that are not the
    // structure, are refused before the provider.
    kip.hKey = 0xDEAD;
    let sign = |parameter, parameter_len| {
        let mut len = 0;
        unsafe { c_sign_message(session, parameter, parameter_len, d, d_len, o, &mut len) }
    };
    assert_eq!(sign((&mut kip as *mut CK_KIP_PARAMS).cast(), kip_len), CKR_KEY_HANDLE_INVALID);
    assert_eq!(sign(kip_ptr, kip_len - 1), CKR_MECHANISM_PARAM_INVALID);
    assert_eq!(daemon.backend.classic_message_parameters().len(), recorded);
}

type CryptFn = unsafe extern "C" fn(
    CK_SESSION_HANDLE,
    *mut std::ffi::c_void,
    CK_ULONG,
    *mut CK_BYTE,
    CK_ULONG,
    *mut CK_BYTE,
    CK_ULONG,
    *mut CK_BYTE,
    *mut CK_ULONG,
) -> CK_RV;
type BeginFn = unsafe extern "C" fn(
    CK_SESSION_HANDLE,
    *mut std::ffi::c_void,
    CK_ULONG,
    *mut CK_BYTE,
    CK_ULONG,
) -> CK_RV;
type NextFn = unsafe extern "C" fn(
    CK_SESSION_HANDLE,
    *mut std::ffi::c_void,
    CK_ULONG,
    *mut CK_BYTE,
    CK_ULONG,
    *mut CK_BYTE,
    *mut CK_ULONG,
    CK_FLAGS,
) -> CK_RV;

#[test]
fn daemon_operation_not_initialized_preserves_output_canaries() {
    // S1 defect 2 regression pin (fixed by the Option/apply refactor, not by
    // a targeted fix): a daemon-generated error arrives with no applicable
    // output effects, so the shim must return the rv without touching the
    // caller's output buffer or length cell. Shim-only Encrypt shape (no
    // daemon init) -> daemon answers OPERATION_NOT_INITIALIZED after the
    // shim captures the output spec -> output bytes AND *pul_output_len
    // canaries preserved.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    set_test_message_shape(
        shim.session,
        state::MessageOperation::Encrypt,
        MessageParameterShape::Unmodeled,
    );
    let input = [0x22_u8; 8];
    let mut output = [0xA5_u8; 8];
    let mut output_len = output.len() as CK_ULONG;
    let rv = unsafe {
        dispatch::general::c_encrypt_message(
            shim.session,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            0,
            input.as_ptr() as CK_BYTE_PTR,
            input.len() as CK_ULONG,
            output.as_mut_ptr(),
            &mut output_len,
        )
    };
    assert_eq!(rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV);
    assert_eq!(output, [0xA5; 8]);
    assert_eq!(output_len, 8);
}

/// S1 defect 4 live-session control (#23.4 solved-package): on a
/// valid admitted session, a backend-returned `ARGUMENTS_BAD`
/// passes through the full stack verbatim with exactly one backend
/// attempt. NULL/nonzero input reaches the default (sanitize-off)
/// daemon unadmitted-by-shape and the backend feed resolver rejects
/// it; the proxy must not translate, wrap, or retry it. (Feed
/// attempts read +2: the NULL/0 AAD resolves Ok and the NULL/8
/// input fails — both counted.) RED history: asserting OK fails
/// with 7 (AB).
#[test]
fn backend_ab_passes_through_verbatim_with_single_attempt() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut iv = [0x11_u8; 12];
    let mut tag = [0_u8; 16];
    let mut parameter = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 96,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
        ulParameterLen: std::mem::size_of_val(&parameter) as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
    );
    let daemon = TestDaemon::shared();
    let calls_before = daemon.backend.message_parameter_call_count();
    let data_before = daemon.backend.data_op_call_count();
    let mut output = [0xA5_u8; 8];
    let mut output_len = output.len() as CK_ULONG;
    let rv = unsafe {
        dispatch::general::c_encrypt_message(
            shim.session,
            (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
            std::mem::size_of_val(&parameter) as CK_ULONG,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            8,
            output.as_mut_ptr(),
            &mut output_len,
        )
    };
    assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV, "backend AB must arrive verbatim");
    assert_eq!(
        daemon.backend.message_parameter_call_count(),
        calls_before + 1,
        "backend reached exactly once (no retry/repeat)"
    );
    assert_eq!(
        daemon.backend.data_op_call_count(),
        data_before + 2,
        "both feeds resolved (AAD Ok, input AB)"
    );
}

/// S1 defect 4 end-to-end (#23.4 solved-package): a stale session
/// carrying a NULL/nonzero input shape answers
/// `SESSION_HANDLE_INVALID` through real shim FFI — never the
/// observed native args-first `ARGUMENTS_BAD` — with output canaries intact
/// and zero backend attempts. Layering note: the shim rejects a
/// closed session with no message shape even earlier
/// (`OPERATION_NOT_INITIALIZED`, observed 145 in the RED probe), so
/// the shape is reinstalled to pin the session-resolution RV
/// exactly. The daemon-side boundary (unmapped virtual session) is
/// pinned separately by the server scope tests.
#[test]
fn stale_session_message_call_yields_shi_without_clobber_or_backend_entry() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    let close_rv = unsafe { dispatch::general::c_close_session(session) };
    assert_eq!(close_rv, CKR_OK as CK_RV);
    set_test_message_shape(
        session,
        state::MessageOperation::Encrypt,
        MessageParameterShape::Unmodeled,
    );
    let daemon = TestDaemon::shared();
    let calls_before = daemon.backend.message_parameter_call_count();
    let data_before = daemon.backend.data_op_call_count();
    let mut output = [0xA5_u8; 8];
    let mut output_len = output.len() as CK_ULONG;
    let rv = unsafe {
        dispatch::general::c_encrypt_message(
            session,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            8,
            output.as_mut_ptr(),
            &mut output_len,
        )
    };
    assert_eq!(rv, CKR_SESSION_HANDLE_INVALID as CK_RV, "stale session must fault SHI, not AB");
    assert_eq!(output, [0xA5; 8], "SHI refusal must not write output");
    assert_eq!(output_len, 8, "SHI refusal must not write output length");
    assert_eq!(
        daemon.backend.message_parameter_call_count(),
        calls_before,
        "SHI refusal must not reach the backend"
    );
    assert_eq!(
        daemon.backend.data_op_call_count(),
        data_before,
        "SHI refusal must not start data ops"
    );
}

#[test]
fn device_error_close_clears_authoritative_message_shapes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    set_test_message_shape(session, state::MessageOperation::Encrypt, MessageParameterShape::Gcm);

    let daemon = TestDaemon::shared();
    daemon.backend.inject_close_error(CkRv::DEVICE_ERROR);
    let rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_error();

    assert_eq!(rv, CKR_DEVICE_ERROR as CK_RV);
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        None,
        "an outcome-ambiguous close must clear authoritative shape state",
    );
}

#[test]
fn general_error_close_preserves_authoritative_message_shapes() {
    // W1-L3-01 fix round: a decoded (backend-origin) GENERAL_ERROR close —
    // e.g. the daemon's per-slot login-lock refusal, which leaves the
    // session alive and the backend untouched — must NOT evict authoritative
    // state (evict_authoritative flips true→false vs the old DEVICE_ERROR
    // refusal). Contrast device_error_close_... (ambiguous → evict) and
    // panicked_close_... (transport-ambiguous GENERAL_ERROR → retain +
    // suspect until settlement, via the origin != Backend arm).
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    set_test_message_shape(session, state::MessageOperation::Encrypt, MessageParameterShape::Gcm);

    let daemon = TestDaemon::shared();
    daemon.backend.inject_close_error(CkRv::GENERAL_ERROR);
    let rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_error();

    assert_eq!(rv, CKR_GENERAL_ERROR as CK_RV);
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a decoded GENERAL_ERROR close refusal must preserve authoritative shape state",
    );

    // The refusal kept the handle valid (Transient settle), so a retry
    // succeeds and then evicts authoritative state terminally.
    let retry_rv = unsafe { dispatch::general::c_close_session(session) };
    assert_eq!(retry_rv, CKR_OK as CK_RV);
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        None,
        "a terminal close must evict authoritative shape state",
    );
}

#[test]
fn panicked_close_retains_and_marks_suspect_until_settlement() {
    // Q01 round 4 (M1): a transport-ambiguous singular close (backend
    // panic -> tonic Internal -> GENERAL_ERROR/Transport) must NOT evict
    // before native settlement — the detached server close still owns
    // the member. The handle stays known + suspect with discriminators
    // intact. The panicked mapping never settles (the server quarantines
    // it suspended), so a later Init honestly reports the daemon's
    // ambiguous FUNCTION_FAILED and stays suspect — never a bogus SHI
    // eviction for a server-known handle.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    set_test_message_shape(session, state::MessageOperation::Encrypt, MessageParameterShape::Gcm);

    let daemon = TestDaemon::shared();
    let calls_before = daemon.backend.close_session_call_count();
    daemon.backend.set_next_message_lifecycle_action(MockMessageLifecycleAction::Panic);
    let rv = unsafe { dispatch::general::c_close_session(session) };

    assert_eq!(rv, CKR_GENERAL_ERROR as CK_RV);
    assert_eq!(daemon.backend.close_session_call_count(), calls_before + 1);
    assert!(state::is_session_known(session), "an ambiguous close must retain the handle");
    assert!(state::is_session_suspect(session), "an ambiguous close must mark the handle suspect");
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "an ambiguous close must preserve authoritative shape state",
    );

    // Settlement honesty: the quarantined member reads ambiguous (the
    // daemon's verdict), never dead — and stays suspect for the next
    // verdict instead of evicting.
    let mut mechanism = sha256_mechanism();
    let digest_rv = unsafe { dispatch::general::c_digest_init(session, &mut mechanism) };
    assert_eq!(
        digest_rv, CKR_FUNCTION_FAILED as CK_RV,
        "a never-settled member must read ambiguous, not handle-invalid"
    );
    assert!(state::is_session_suspect(session), "an ambiguous daemon verdict must stay suspect");
    assert!(state::is_session_known(session), "an ambiguous verdict must not evict");
}

#[test]
fn session_cancel_success_is_bit_selective_for_message_shapes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();

    for operation in [
        state::MessageOperation::Encrypt,
        state::MessageOperation::Decrypt,
        state::MessageOperation::Sign,
        state::MessageOperation::Verify,
    ] {
        set_test_message_shape(shim.session, operation, MessageParameterShape::Unmodeled);
    }

    let rv = unsafe {
        dispatch::general::c_session_cancel(shim.session, CKF_MESSAGE_ENCRYPT | CKF_MESSAGE_SIGN)
    };
    assert_eq!(rv, CKR_OK as CK_RV);
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        None,
        "the selected encrypt shape must be cleared",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Sign),
        None,
        "the selected sign shape must be cleared",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Decrypt),
        Some(MessageParameterShape::Unmodeled),
        "an unselected decrypt shape must survive",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Verify),
        Some(MessageParameterShape::Unmodeled),
        "an unselected verify shape must survive",
    );

    let zero_flags_rv = unsafe { dispatch::general::c_session_cancel(shim.session, 0) };
    assert_eq!(zero_flags_rv, CKR_OK as CK_RV);
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Decrypt),
        Some(MessageParameterShape::Unmodeled),
        "flags=0 must clear nothing",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Verify),
        Some(MessageParameterShape::Unmodeled),
        "flags=0 must clear nothing",
    );
}

#[test]
fn session_cancel_error_origin_controls_selected_shim_shapes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let daemon = TestDaemon::shared();

    for (action, expected_rv, selected_shape) in [
        (
            MockMessageLifecycleAction::Return(CkRv::FUNCTION_FAILED),
            CKR_FUNCTION_FAILED as CK_RV,
            Some(MessageParameterShape::Unmodeled),
        ),
        (MockMessageLifecycleAction::Return(CkRv::DEVICE_ERROR), CKR_DEVICE_ERROR as CK_RV, None),
        (MockMessageLifecycleAction::Panic, CKR_GENERAL_ERROR as CK_RV, None),
    ] {
        for operation in [
            state::MessageOperation::Encrypt,
            state::MessageOperation::Decrypt,
            state::MessageOperation::Sign,
            state::MessageOperation::Verify,
        ] {
            set_test_message_shape(shim.session, operation, MessageParameterShape::Unmodeled);
        }
        let calls_before = daemon.backend.message_lifecycle_call_count();
        daemon.backend.set_next_message_lifecycle_action(action);

        let rv = unsafe {
            dispatch::general::c_session_cancel(
                shim.session,
                CKF_MESSAGE_ENCRYPT | CKF_MESSAGE_SIGN,
            )
        };

        assert_eq!(rv, expected_rv, "{action:?}");
        assert_eq!(daemon.backend.message_lifecycle_call_count(), calls_before + 1);
        assert_eq!(
            test_message_shape(shim.session, state::MessageOperation::Encrypt),
            selected_shape,
            "{action:?} encrypt",
        );
        assert_eq!(
            test_message_shape(shim.session, state::MessageOperation::Sign),
            selected_shape,
            "{action:?} sign",
        );
        assert_eq!(
            test_message_shape(shim.session, state::MessageOperation::Decrypt),
            Some(MessageParameterShape::Unmodeled),
            "{action:?} unselected decrypt",
        );
        assert_eq!(
            test_message_shape(shim.session, state::MessageOperation::Verify),
            Some(MessageParameterShape::Unmodeled),
            "{action:?} unselected verify",
        );
    }
}

#[test]
fn pointer_safe_message_every_entrypoint_requires_capability_before_pointer_state_or_rpc() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let daemon = TestDaemon::shared();
    for (operation, shape) in [
        (state::MessageOperation::Encrypt, MessageParameterShape::Gcm),
        (state::MessageOperation::Decrypt, MessageParameterShape::Gcm),
        (state::MessageOperation::Sign, MessageParameterShape::Unmodeled),
        (state::MessageOperation::Verify, MessageParameterShape::Unmodeled),
    ] {
        set_test_message_shape(shim.session, operation, shape);
    }
    let backend_counts_before = (
        daemon.backend.data_op_call_count(),
        daemon.backend.message_begin_call_count(),
        daemon.backend.message_init_contract_call_count(),
        daemon.backend.message_lifecycle_call_count(),
        daemon.backend.message_parameter_call_count(),
    );
    // Genuine lack (Q01 round 5): a fresh advertisement without the
    // capability fails closed with no re-qualification RPC. Transport loss
    // (`invalidate_...`) instead re-qualifies on the next message call —
    // see `timed_out_close_requalifies_message_capability_for_surviving_operation`.
    crate::interface_probe::revoke_pointer_safe_message_parameters_for_tests();

    macro_rules! assert_capability_rejected {
        ($name:literal, $call:expr) => {
            assert_eq!(unsafe { $call }, CKR_FUNCTION_NOT_SUPPORTED as CK_RV, $name,);
        };
    }

    let poison_mechanism: CK_MECHANISM_PTR = std::ptr::dangling_mut();
    let poison_parameter: *mut ::std::ffi::c_void = std::ptr::dangling_mut();
    let poison_bytes: CK_BYTE_PTR = std::ptr::dangling_mut();
    let poison_len: *mut CK_ULONG = std::ptr::dangling_mut();

    type InitFn =
        unsafe extern "C" fn(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) -> CK_RV;
    for (name, init) in [
        ("MessageEncryptInit", dispatch::general::c_message_encrypt_init as InitFn),
        ("MessageDecryptInit", dispatch::general::c_message_decrypt_init as InitFn),
        ("MessageSignInit", dispatch::general::c_message_sign_init as InitFn),
        ("MessageVerifyInit", dispatch::general::c_message_verify_init as InitFn),
    ] {
        assert_eq!(
            unsafe { init(shim.session, poison_mechanism, 1) },
            CKR_FUNCTION_NOT_SUPPORTED as CK_RV,
            "{name} must gate before reading a non-NULL mechanism",
        );
        assert_eq!(
            unsafe { init(shim.session, std::ptr::null_mut(), 1) },
            CKR_FUNCTION_NOT_SUPPORTED as CK_RV,
            "{name} cancel must be capability-gated too",
        );
    }

    assert_capability_rejected!(
        "EncryptMessage",
        dispatch::general::c_encrypt_message(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            1,
            poison_bytes,
            poison_len,
        )
    );
    assert_capability_rejected!(
        "EncryptMessageBegin",
        dispatch::general::c_encrypt_message_begin(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
        )
    );
    assert_capability_rejected!(
        "EncryptMessageNext",
        dispatch::general::c_encrypt_message_next(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            poison_len,
            CKF_END_OF_MESSAGE,
        )
    );
    assert_capability_rejected!(
        "DecryptMessage",
        dispatch::general::c_decrypt_message(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            1,
            poison_bytes,
            poison_len,
        )
    );
    assert_capability_rejected!(
        "DecryptMessageBegin",
        dispatch::general::c_decrypt_message_begin(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
        )
    );
    assert_capability_rejected!(
        "DecryptMessageNext",
        dispatch::general::c_decrypt_message_next(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            poison_len,
            CKF_END_OF_MESSAGE,
        )
    );
    assert_capability_rejected!(
        "SignMessage",
        dispatch::general::c_sign_message(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            poison_len,
        )
    );
    assert_capability_rejected!(
        "SignMessageBegin",
        dispatch::general::c_sign_message_begin(shim.session, poison_parameter, 1)
    );
    assert_capability_rejected!(
        "SignMessageNext",
        dispatch::general::c_sign_message_next(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            poison_len,
        )
    );
    assert_capability_rejected!(
        "SignMessageNext(feed)",
        dispatch::general::c_sign_message_next(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            std::ptr::null_mut(),
        )
    );
    assert_capability_rejected!(
        "VerifyMessage",
        dispatch::general::c_verify_message(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            1,
        )
    );
    assert_capability_rejected!(
        "VerifyMessageBegin",
        dispatch::general::c_verify_message_begin(shim.session, poison_parameter, 1)
    );
    assert_capability_rejected!(
        "VerifyMessageNext",
        dispatch::general::c_verify_message_next(
            shim.session,
            poison_parameter,
            1,
            poison_bytes,
            1,
            poison_bytes,
            1,
        )
    );

    type FinalFn = unsafe extern "C" fn(CK_SESSION_HANDLE) -> CK_RV;
    for (name, final_call) in [
        ("MessageEncryptFinal", dispatch::general::c_message_encrypt_final as FinalFn),
        ("MessageDecryptFinal", dispatch::general::c_message_decrypt_final as FinalFn),
        ("MessageSignFinal", dispatch::general::c_message_sign_final as FinalFn),
        ("MessageVerifyFinal", dispatch::general::c_message_verify_final as FinalFn),
    ] {
        assert_eq!(
            unsafe { final_call(shim.session) },
            CKR_FUNCTION_NOT_SUPPORTED as CK_RV,
            "{name}",
        );
    }
    assert_capability_rejected!(
        "SessionCancel",
        dispatch::general::c_session_cancel(
            shim.session,
            CKF_MESSAGE_ENCRYPT | CKF_MESSAGE_DECRYPT | CKF_MESSAGE_SIGN | CKF_MESSAGE_VERIFY,
        )
    );
    assert_capability_rejected!(
        "SessionCancel(mixed classic and message)",
        dispatch::general::c_session_cancel(shim.session, CKF_ENCRYPT | CKF_MESSAGE_ENCRYPT,)
    );

    assert_eq!(
        (
            daemon.backend.data_op_call_count(),
            daemon.backend.message_begin_call_count(),
            daemon.backend.message_init_contract_call_count(),
            daemon.backend.message_lifecycle_call_count(),
            daemon.backend.message_parameter_call_count(),
        ),
        backend_counts_before,
        "capability rejection must occur before every covered provider call",
    );

    assert_eq!(
        unsafe { dispatch::general::c_session_cancel(shim.session, 0) },
        CKR_OK as CK_RV,
        "flags=0 remains safe against a legacy daemon",
    );
    assert_eq!(
        unsafe { dispatch::general::c_session_cancel(shim.session, CKF_ENCRYPT) },
        CKR_OK as CK_RV,
        "classic-only cancellation remains safe against a legacy daemon",
    );

    for (operation, shape) in [
        (state::MessageOperation::Encrypt, MessageParameterShape::Gcm),
        (state::MessageOperation::Decrypt, MessageParameterShape::Gcm),
        (state::MessageOperation::Sign, MessageParameterShape::Unmodeled),
        (state::MessageOperation::Verify, MessageParameterShape::Unmodeled),
    ] {
        assert_eq!(
            test_message_shape(shim.session, operation),
            Some(shape),
            "capability rejection must occur before taking or clearing {operation:?} state",
        );
    }
}

#[test]
fn set_operation_state_success_clears_all_message_shapes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let source_session = shim.open_additional_session();
    let key = create_object(source_session);
    let mut mechanism = rsa_pkcs_mechanism();
    let init_rv = unsafe { dispatch::general::c_sign_init(source_session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV);
    let operation_state =
        export_operation_state(source_session, CKR_OK as CK_RV, MOCK_STATE_LEN as usize);
    assert_eq!(unsafe { dispatch::general::c_close_session(source_session) }, CKR_OK as CK_RV,);

    for operation in [
        state::MessageOperation::Encrypt,
        state::MessageOperation::Decrypt,
        state::MessageOperation::Sign,
        state::MessageOperation::Verify,
    ] {
        set_test_message_shape(shim.session, operation, MessageParameterShape::Unmodeled);
    }

    let restore_rv = unsafe {
        dispatch::general::c_set_operation_state(
            shim.session,
            operation_state.as_ptr() as CK_BYTE_PTR,
            operation_state.len() as CK_ULONG,
            0,
            0,
        )
    };
    assert_eq!(restore_rv, CKR_OK as CK_RV);
    for operation in [
        state::MessageOperation::Encrypt,
        state::MessageOperation::Decrypt,
        state::MessageOperation::Sign,
        state::MessageOperation::Verify,
    ] {
        assert_eq!(
            test_message_shape(shim.session, operation),
            None,
            "successful opaque state restore must clear every message shape",
        );
    }
}

#[test]
fn set_operation_state_error_origin_controls_all_shim_shapes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let daemon = TestDaemon::shared();
    let source_session = shim.open_additional_session();
    let mut mechanism = sha256_mechanism();
    let init_rv = unsafe { dispatch::general::c_digest_init(source_session, &mut mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV);
    let operation_state =
        export_operation_state(source_session, CKR_OK as CK_RV, MOCK_STATE_LEN as usize);

    for (action, expected_rv, expected_shape) in [
        (
            MockMessageLifecycleAction::Return(CkRv::FUNCTION_FAILED),
            CKR_FUNCTION_FAILED as CK_RV,
            Some(MessageParameterShape::Unmodeled),
        ),
        (MockMessageLifecycleAction::Return(CkRv::DEVICE_ERROR), CKR_DEVICE_ERROR as CK_RV, None),
        (MockMessageLifecycleAction::Panic, CKR_GENERAL_ERROR as CK_RV, None),
    ] {
        for operation in [
            state::MessageOperation::Encrypt,
            state::MessageOperation::Decrypt,
            state::MessageOperation::Sign,
            state::MessageOperation::Verify,
        ] {
            set_test_message_shape(shim.session, operation, MessageParameterShape::Unmodeled);
        }
        let calls_before = daemon.backend.message_lifecycle_call_count();
        daemon.backend.set_next_message_lifecycle_action(action);

        let rv = unsafe {
            dispatch::general::c_set_operation_state(
                shim.session,
                operation_state.as_ptr() as CK_BYTE_PTR,
                operation_state.len() as CK_ULONG,
                0,
                0,
            )
        };

        assert_eq!(rv, expected_rv, "{action:?}");
        assert_eq!(daemon.backend.message_lifecycle_call_count(), calls_before + 1);
        for operation in [
            state::MessageOperation::Encrypt,
            state::MessageOperation::Decrypt,
            state::MessageOperation::Sign,
            state::MessageOperation::Verify,
        ] {
            assert_eq!(
                test_message_shape(shim.session, operation),
                expected_shape,
                "{action:?} {operation:?}",
            );
        }
    }
}

#[test]
fn one_shot_digest_output_is_not_replayed_through_digest_final() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut mechanism = sha256_mechanism();

    let init_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV);

    let data = b"replay";
    let mut len = 0;
    let digest_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    assert_eq!(digest_rv, CKR_OK as CK_RV);
    assert_eq!(len as usize, SHA256_DIGEST_LEN);

    let mut digest_out = [0_u8; SHA256_DIGEST_LEN];
    let mut digest_out_len = digest_out.len() as CK_ULONG;
    let digest_data_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            digest_out.as_mut_ptr(),
            &mut digest_out_len,
        )
    };
    assert_eq!(digest_data_rv, CKR_OK as CK_RV);

    let mut out = [0_u8; SHA256_DIGEST_LEN];
    let mut out_len = out.len() as CK_ULONG;
    let final_rv =
        unsafe { dispatch::general::c_digest_final(shim.session, out.as_mut_ptr(), &mut out_len) };
    assert_eq!(final_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV);
}

#[test]
fn cached_operation_state_is_not_reused_after_set_operation_state() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut digest_mechanism = sha256_mechanism();

    let init_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut digest_mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV);

    let mut cached_len = 0;
    let size_rv = unsafe {
        dispatch::general::c_get_operation_state(
            shim.session,
            std::ptr::null_mut(),
            &mut cached_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV);
    assert_eq!(cached_len, MOCK_STATE_LEN);

    let second_session = shim.open_additional_session();
    let key = create_object(second_session);
    let mut sign_mechanism = rsa_pkcs_mechanism();
    let sign_init_rv =
        unsafe { dispatch::general::c_sign_init(second_session, &mut sign_mechanism, key) };
    assert_eq!(sign_init_rv, CKR_OK as CK_RV);
    let sign_blob = export_operation_state(second_session, CKR_OK as CK_RV, cached_len as usize);
    let close_rv = unsafe { dispatch::general::c_close_session(second_session) };
    assert_eq!(close_rv, CKR_OK as CK_RV);

    let data = b"digest";
    let mut digest_out = [0_u8; SHA256_DIGEST_LEN];
    let mut digest_len = digest_out.len() as CK_ULONG;
    let digest_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            digest_out.as_mut_ptr(),
            &mut digest_len,
        )
    };
    assert_eq!(digest_rv, CKR_OK as CK_RV);

    let restore_rv = unsafe {
        dispatch::general::c_set_operation_state(
            shim.session,
            sign_blob.as_ptr() as CK_BYTE_PTR,
            sign_blob.len() as CK_ULONG,
            0,
            0,
        )
    };
    assert_eq!(restore_rv, CKR_OK as CK_RV);

    // Two sealed states always differ, so ask the provider which operation it has.
    export_operation_state(shim.session, CKR_OK as CK_RV, sign_blob.len());
    let update_rv = unsafe {
        dispatch::general::c_sign_update(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV);
}

#[test]
fn restored_operation_clears_prior_digest_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut digest_mechanism = sha256_mechanism();

    let digest_init_rv =
        unsafe { dispatch::general::c_digest_init(shim.session, &mut digest_mechanism) };
    assert_eq!(digest_init_rv, CKR_OK as CK_RV);

    let stale_data = b"stale";
    let mut stale_len = 0;
    let stale_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            stale_data.as_ptr() as CK_BYTE_PTR,
            stale_data.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut stale_len,
        )
    };
    assert_eq!(stale_rv, CKR_OK as CK_RV);
    assert_eq!(stale_len as usize, SHA256_DIGEST_LEN);

    let mut stale_out = [0_u8; SHA256_DIGEST_LEN];
    let mut stale_out_len = stale_out.len() as CK_ULONG;
    let stale_data_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            stale_data.as_ptr() as CK_BYTE_PTR,
            stale_data.len() as CK_ULONG,
            stale_out.as_mut_ptr(),
            &mut stale_out_len,
        )
    };
    assert_eq!(stale_data_rv, CKR_OK as CK_RV);

    let second_session = shim.open_additional_session();
    let key = create_object(second_session);
    let mut sign_mechanism = rsa_pkcs_mechanism();
    let sign_init_rv =
        unsafe { dispatch::general::c_sign_init(second_session, &mut sign_mechanism, key) };
    assert_eq!(sign_init_rv, CKR_OK as CK_RV);

    let mut sign_blob_len = 0;
    let sign_blob_size_rv = unsafe {
        dispatch::general::c_get_operation_state(
            second_session,
            std::ptr::null_mut(),
            &mut sign_blob_len,
        )
    };
    assert_eq!(sign_blob_size_rv, CKR_OK as CK_RV);
    let sign_blob = export_operation_state(second_session, CKR_OK as CK_RV, sign_blob_len as usize);
    let close_rv = unsafe { dispatch::general::c_close_session(second_session) };
    assert_eq!(close_rv, CKR_OK as CK_RV);

    let restore_rv = unsafe {
        dispatch::general::c_set_operation_state(
            shim.session,
            sign_blob.as_ptr() as CK_BYTE_PTR,
            sign_blob.len() as CK_ULONG,
            0,
            0,
        )
    };
    assert_eq!(restore_rv, CKR_OK as CK_RV);

    let fresh_data = b"fresh";
    let mut digest_out = [0_u8; SHA256_DIGEST_LEN];
    let mut digest_len = digest_out.len() as CK_ULONG;
    let digest_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            fresh_data.as_ptr() as CK_BYTE_PTR,
            fresh_data.len() as CK_ULONG,
            digest_out.as_mut_ptr(),
            &mut digest_len,
        )
    };
    assert_eq!(digest_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV);
}

#[test]
fn restored_operation_clears_message_operation_shapes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();

    let second_session = shim.open_additional_session();
    let key = create_object(second_session);
    let mut sign_mechanism = rsa_pkcs_mechanism();
    let sign_init_rv =
        unsafe { dispatch::general::c_sign_init(second_session, &mut sign_mechanism, key) };
    assert_eq!(sign_init_rv, CKR_OK as CK_RV);

    let mut sign_blob_len = 0;
    let sign_blob_size_rv = unsafe {
        dispatch::general::c_get_operation_state(
            second_session,
            std::ptr::null_mut(),
            &mut sign_blob_len,
        )
    };
    assert_eq!(sign_blob_size_rv, CKR_OK as CK_RV);
    let sign_blob = export_operation_state(second_session, CKR_OK as CK_RV, sign_blob_len as usize);
    let close_rv = unsafe { dispatch::general::c_close_session(second_session) };
    assert_eq!(close_rv, CKR_OK as CK_RV);

    // W1-C6-04: the dead two-call output caches are gone; a successful
    // restore still clears the session's message-operation shapes.
    set_test_message_shape(
        shim.session,
        state::MessageOperation::Encrypt,
        MessageParameterShape::Gcm,
    );

    let restore_rv = unsafe {
        dispatch::general::c_set_operation_state(
            shim.session,
            sign_blob.as_ptr() as CK_BYTE_PTR,
            sign_blob.len() as CK_ULONG,
            0,
            0,
        )
    };
    assert_eq!(restore_rv, CKR_OK as CK_RV);

    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        None,
        "a successful restore must clear message-operation shapes",
    );
}

#[test]
fn cached_operation_state_is_not_reused_after_operation_reinit() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut digest_mechanism = sha256_mechanism();

    let digest_init_rv =
        unsafe { dispatch::general::c_digest_init(shim.session, &mut digest_mechanism) };
    assert_eq!(digest_init_rv, CKR_OK as CK_RV);

    let mut cached_len = 0;
    let size_rv = unsafe {
        dispatch::general::c_get_operation_state(
            shim.session,
            std::ptr::null_mut(),
            &mut cached_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV);
    assert_eq!(cached_len, MOCK_STATE_LEN);

    let data = b"digest";
    let mut digest_out = [0_u8; SHA256_DIGEST_LEN];
    let mut digest_len = digest_out.len() as CK_ULONG;
    let digest_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            digest_out.as_mut_ptr(),
            &mut digest_len,
        )
    };
    assert_eq!(digest_rv, CKR_OK as CK_RV);

    let key = create_object(shim.session);
    let mut sign_mechanism = rsa_pkcs_mechanism();
    let sign_init_rv =
        unsafe { dispatch::general::c_sign_init(shim.session, &mut sign_mechanism, key) };
    assert_eq!(sign_init_rv, CKR_OK as CK_RV);

    let sign_blob = export_operation_state(shim.session, CKR_OK as CK_RV, cached_len as usize);
    // The state is that of the signature, not the remembered one of the digest.
    let restored = shim.open_additional_session();
    let restore_rv = unsafe {
        dispatch::general::c_set_operation_state(
            restored,
            sign_blob.as_ptr() as CK_BYTE_PTR,
            sign_blob.len() as CK_ULONG,
            0,
            0,
        )
    };
    assert_eq!(restore_rv, CKR_OK as CK_RV);
    let update_rv = unsafe {
        dispatch::general::c_sign_update(
            restored,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV);
}

#[test]
fn exact_digest_size_query_returns_length_without_copy() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut mechanism = sha256_mechanism();

    let init_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_DigestInit");

    let data = b"hello";
    // NULL output pointer = size query; pul_digest_len must be initialised but
    // its incoming value is ignored by the exact path.
    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut out_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_Digest(size query)");
    // Mock digest returns 4 bytes (sum of input bytes as u32 big-endian)
    assert_eq!(out_len as usize, SHA256_DIGEST_LEN, "returned_len is the SHA-256 length");

    let mut too_small = [0_u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    let too_small_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            too_small.as_mut_ptr(),
            &mut too_small_len,
        )
    };
    assert_eq!(too_small_rv, CKR_BUFFER_TOO_SMALL as CK_RV, "C_Digest(too small)");
    assert_eq!(
        too_small_len as usize, SHA256_DIGEST_LEN,
        "too-small call returns the required length"
    );

    let mut out = [0_u8; SHA256_DIGEST_LEN];
    let mut data_len = out.len() as CK_ULONG;
    let data_rv = unsafe {
        dispatch::general::c_digest(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut data_len,
        )
    };
    assert_eq!(data_rv, CKR_OK as CK_RV, "C_Digest(data query)");
    assert_eq!(data_len as usize, SHA256_DIGEST_LEN, "data query returned_len");
    assert_eq!(out, expected_mock_digest(data), "mock digest output is the echo bytes");
}

#[test]
fn exact_digest_final_size_query_does_not_consume_state() {
    // OASIS specifies that C_DigestFinal does not terminate the active digest
    // operation when it returns CKR_OK for a size query or CKR_BUFFER_TOO_SMALL.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let mut mechanism = sha256_mechanism();

    let init_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_DigestInit");

    let part = b"abc";
    let update_rv = unsafe {
        dispatch::general::c_digest_update(
            shim.session,
            part.as_ptr() as CK_BYTE_PTR,
            part.len() as CK_ULONG,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_DigestUpdate");

    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_digest_final(shim.session, std::ptr::null_mut(), &mut out_len)
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_DigestFinal(size query)");
    assert_eq!(out_len as usize, SHA256_DIGEST_LEN, "size query returned_len");

    let mut too_small = [0_u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    let too_small_rv = unsafe {
        dispatch::general::c_digest_final(shim.session, too_small.as_mut_ptr(), &mut too_small_len)
    };
    assert_eq!(too_small_rv, CKR_BUFFER_TOO_SMALL as CK_RV, "C_DigestFinal(too small)");
    assert_eq!(
        too_small_len as usize, SHA256_DIGEST_LEN,
        "too-small call returns the required length"
    );

    let mut out = [0_u8; SHA256_DIGEST_LEN];
    let mut data_len = out.len() as CK_ULONG;
    let data_rv =
        unsafe { dispatch::general::c_digest_final(shim.session, out.as_mut_ptr(), &mut data_len) };
    assert_eq!(data_rv, CKR_OK as CK_RV, "C_DigestFinal(data query)");
    assert_eq!(data_len as usize, SHA256_DIGEST_LEN, "data query returned_len");
    assert_eq!(out, expected_mock_digest_final(), "mock digest_final output is the echo bytes");
}

#[test]
fn exact_sign_size_query_returns_length_without_copy() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    let init_rv = unsafe { dispatch::general::c_sign_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_SignInit");

    let data = b"hello";
    // NULL output pointer = size query
    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_sign(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut out_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_Sign(size query)");
    // MockBackend returns a 2-byte deterministic echo signature
    assert_eq!(out_len, 2, "returned_len should be 2 for mock sign output");

    let mut too_small = [0_u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    let too_small_rv = unsafe {
        dispatch::general::c_sign(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            too_small.as_mut_ptr(),
            &mut too_small_len,
        )
    };
    assert_eq!(too_small_rv, CKR_BUFFER_TOO_SMALL as CK_RV, "C_Sign(too small)");
    assert_eq!(too_small_len, 2, "too-small call should return required length");

    let mut out = [0_u8; 2];
    let mut data_len = out.len() as CK_ULONG;
    let data_rv = unsafe {
        dispatch::general::c_sign(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut data_len,
        )
    };
    assert_eq!(data_rv, CKR_OK as CK_RV, "C_Sign(data query)");
    assert_eq!(data_len, 2, "data query returned_len should be 2");
    assert_eq!(out, expected_mock_sign(data), "mock sign output is the echo bytes");
}

#[test]
fn exact_sign_final_size_query_does_not_consume_state() {
    // OASIS specifies that C_SignFinal does not terminate the active signing
    // operation when it returns CKR_OK for a size query or CKR_BUFFER_TOO_SMALL.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    let init_rv = unsafe { dispatch::general::c_sign_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_SignInit");

    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_sign_final(shim.session, std::ptr::null_mut(), &mut out_len)
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_SignFinal(size query)");
    // MockBackend sign_final returns a 2-byte deterministic echo
    assert_eq!(out_len, 2, "size query returned_len should be 2");

    let mut too_small = [0_u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    let too_small_rv = unsafe {
        dispatch::general::c_sign_final(shim.session, too_small.as_mut_ptr(), &mut too_small_len)
    };
    assert_eq!(too_small_rv, CKR_BUFFER_TOO_SMALL as CK_RV, "C_SignFinal(too small)");
    assert_eq!(too_small_len, 2, "too-small call should return required length");

    let mut out = [0_u8; 2];
    let mut data_len = out.len() as CK_ULONG;
    let data_rv =
        unsafe { dispatch::general::c_sign_final(shim.session, out.as_mut_ptr(), &mut data_len) };
    assert_eq!(data_rv, CKR_OK as CK_RV, "C_SignFinal(data query)");
    assert_eq!(data_len, 2, "data query returned_len should be 2");
    assert_eq!(out, expected_mock_sign_final(), "mock sign_final output is the echo bytes");
}

#[test]
fn sign_init_null_mechanism_cancels_active_sign_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    let init_rv = unsafe { dispatch::general::c_sign_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_SignInit");

    let update_rv = unsafe {
        dispatch::general::c_sign_update(
            shim.session,
            b"cancel-me".as_ptr() as CK_BYTE_PTR,
            b"cancel-me".len() as CK_ULONG,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_SignUpdate");

    let cancel_rv =
        unsafe { dispatch::general::c_sign_init(shim.session, std::ptr::null_mut(), 0) };
    assert_eq!(cancel_rv, CKR_OK as CK_RV, "C_SignInit(NULL_PTR)");

    let mut out = [0_u8; 2];
    let mut out_len = out.len() as CK_ULONG;
    let final_rv =
        unsafe { dispatch::general::c_sign_final(shim.session, out.as_mut_ptr(), &mut out_len) };
    assert_eq!(
        final_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "C_SignFinal after NULL init cancellation"
    );
}

#[test]
fn verify_init_null_mechanism_cancels_active_verify_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    let init_rv = unsafe { dispatch::general::c_verify_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_VerifyInit");

    let update_rv = unsafe {
        dispatch::general::c_verify_update(
            shim.session,
            b"cancel-me".as_ptr() as CK_BYTE_PTR,
            b"cancel-me".len() as CK_ULONG,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_VerifyUpdate");

    let cancel_rv =
        unsafe { dispatch::general::c_verify_init(shim.session, std::ptr::null_mut(), 0) };
    assert_eq!(cancel_rv, CKR_OK as CK_RV, "C_VerifyInit(NULL_PTR)");

    let signature = [0xDE, 0xAD];
    let final_rv = unsafe {
        dispatch::general::c_verify_final(
            shim.session,
            signature.as_ptr() as CK_BYTE_PTR,
            signature.len() as CK_ULONG,
        )
    };
    assert_eq!(
        final_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "C_VerifyFinal after NULL init cancellation"
    );
}

#[test]
fn sign_recover_init_null_mechanism_cancels_active_sign_recover_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    let init_rv =
        unsafe { dispatch::general::c_sign_recover_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_SignRecoverInit");

    let cancel_rv =
        unsafe { dispatch::general::c_sign_recover_init(shim.session, std::ptr::null_mut(), 0) };
    assert_eq!(cancel_rv, CKR_OK as CK_RV, "C_SignRecoverInit(NULL_PTR)");

    let data = b"cancel-me";
    let mut out = [0_u8; 2];
    let mut out_len = out.len() as CK_ULONG;
    let recover_rv = unsafe {
        dispatch::general::c_sign_recover(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    assert_eq!(
        recover_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "C_SignRecover after NULL init cancellation"
    );
}

#[test]
fn verify_recover_init_null_mechanism_cancels_active_verify_recover_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    let init_rv =
        unsafe { dispatch::general::c_verify_recover_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_VerifyRecoverInit");

    let cancel_rv =
        unsafe { dispatch::general::c_verify_recover_init(shim.session, std::ptr::null_mut(), 0) };
    assert_eq!(cancel_rv, CKR_OK as CK_RV, "C_VerifyRecoverInit(NULL_PTR)");

    let signature = [0xDE, 0xAD];
    let mut out = [0_u8; 2];
    let mut out_len = out.len() as CK_ULONG;
    let recover_rv = unsafe {
        dispatch::general::c_verify_recover(
            shim.session,
            signature.as_ptr() as CK_BYTE_PTR,
            signature.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    assert_eq!(
        recover_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "C_VerifyRecover after NULL init cancellation"
    );
}

fn aes_ecb_mechanism() -> CK_MECHANISM {
    CK_MECHANISM { mechanism: CKM_AES_ECB, pParameter: std::ptr::null_mut(), ulParameterLen: 0 }
}

fn aes_gcm_mechanism(params: &mut CK_GCM_PARAMS) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: params as *mut CK_GCM_PARAMS as CK_VOID_PTR,
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    }
}

fn generic_mechanism() -> CK_MECHANISM {
    CK_MECHANISM { mechanism: 0x00000001, pParameter: std::ptr::null_mut(), ulParameterLen: 0 }
}

#[test]
fn gcm_generated_iv_round_trips_through_shim_client_and_server() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let generated_iv = vec![0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB];
    daemon.backend.set_encrypt_init_output(Some(CkMechanismParams::Gcm(GcmParams {
        iv_bits: 96,
        iv_buffer_len: generated_iv.len() as u64,
        tag_bits: 128,
        iv_presence: PointerBytes::from_legacy(&generated_iv, false),
        aad_presence: PointerBytes::from_legacy(b"aad", false),
    })));

    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut iv_buffer = [0_u8; 12];
    let mut aad = *b"aad";
    let mut params = CK_GCM_PARAMS {
        pIv: iv_buffer.as_mut_ptr(),
        ulIvLen: 0,
        ulIvBits: 96,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism = aes_gcm_mechanism(&mut params);

    let rv = unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) };

    daemon.backend.set_encrypt_init_output(None);
    assert_eq!(rv, CKR_OK as CK_RV, "C_EncryptInit");
    let (ul_iv_len, ul_iv_bits, ul_tag_bits) = (params.ulIvLen, params.ulIvBits, params.ulTagBits);
    assert_eq!(ul_iv_len, generated_iv.len() as CK_ULONG, "provider IV length writeback");
    assert_eq!(ul_iv_bits, 96, "provider IV bit length writeback");
    assert_eq!(ul_tag_bits, 128, "provider tag bit length writeback");
    assert_eq!(iv_buffer.as_slice(), generated_iv.as_slice(), "generated IV writeback");

    // Single-part C_Encrypt leaves the app-visible IV exactly as C_EncryptInit
    // delivered it: no cross-call writeback (W1-C6-01), byte-identical to a
    // native module that generates the IV at Init time.
    let plaintext = b"hello";
    let mut ciphertext = [0_u8; 5];
    let mut ciphertext_len = ciphertext.len() as CK_ULONG;
    let encrypt_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            plaintext.as_ptr() as CK_BYTE_PTR,
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        )
    };
    assert_eq!(encrypt_rv, CKR_OK as CK_RV, "C_Encrypt(data)");
    assert_eq!(ciphertext_len, plaintext.len() as CK_ULONG);
    assert_eq!(ciphertext, [0x2A, 0x27, 0x2E, 0x2E, 0x2D], "mock ciphertext");
    let ul_iv_len_after = params.ulIvLen;
    assert_eq!(
        ul_iv_len_after,
        generated_iv.len() as CK_ULONG,
        "IV length stable across C_Encrypt"
    );
    assert_eq!(
        iv_buffer.as_slice(),
        generated_iv.as_slice(),
        "app-visible IV unchanged by C_Encrypt"
    );
}

/// W1-C6-01: `C_Encrypt` must never write into `C_EncryptInit`-scope caller
/// memory. (This test previously asserted the delayed writeback that retained
/// the caller's `pParameter` address across FFI calls — a use-after-scope
/// write the caller may legally invalidate by freeing that memory. The P0 fix
/// removed the delayed path: the IV is delivered only at Init, while the
/// caller's memory is live.)
#[test]
fn gcm_encrypt_does_not_write_back_to_init_scope_memory() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let generated_iv = vec![0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB];
    daemon.backend.set_encrypt_exact_output(Some(CkMechanismParams::Gcm(GcmParams {
        iv_bits: 96,
        iv_buffer_len: generated_iv.len() as u64,
        tag_bits: 128,
        iv_presence: PointerBytes::from_legacy(&generated_iv, false),
        aad_presence: PointerBytes::from_legacy(b"aad", false),
    })));

    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut iv_buffer = [0_u8; 12];
    let mut aad = *b"aad";
    let mut params = CK_GCM_PARAMS {
        pIv: iv_buffer.as_mut_ptr(),
        ulIvLen: 0,
        ulIvBits: 96,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism = aes_gcm_mechanism(&mut params);

    let init_rv = unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_EncryptInit");
    assert_eq!(iv_buffer, [0; 12], "delayed IV is not available during init");

    let plaintext = b"hello";
    let mut ciphertext = [0_u8; 5];
    let mut ciphertext_len = ciphertext.len() as CK_ULONG;
    let encrypt_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            plaintext.as_ptr() as CK_BYTE_PTR,
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        )
    };

    daemon.backend.set_encrypt_exact_output(None);
    assert_eq!(encrypt_rv, CKR_OK as CK_RV, "C_Encrypt(data)");
    assert_eq!(ciphertext_len, plaintext.len() as CK_ULONG);
    assert_eq!(ciphertext, [0x2A, 0x27, 0x2E, 0x2E, 0x2D], "mock ciphertext");
    // The Init-scope buffer is deliberately kept alive so a cross-call write
    // is deterministically observable: any retained-pointer writeback lands here.
    let ul_iv_len = params.ulIvLen;
    assert_eq!(ul_iv_len, 0, "W1-C6-01: C_Encrypt must not touch Init-scope params");
    assert_eq!(
        iv_buffer, [0; 12],
        "W1-C6-01: C_Encrypt must not write the IV into Init-scope caller memory"
    );
}

/// W1-C6-01: neither the size query nor the data call may write into
/// `C_EncryptInit`-scope caller memory (renamed from the delayed-writeback
/// assertion it replaced — see `gcm_encrypt_does_not_write_back_to_init_scope_memory`).
#[test]
fn gcm_encrypt_size_query_leaves_init_scope_memory_untouched() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let generated_iv = vec![0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB];
    daemon.backend.set_encrypt_exact_output(Some(CkMechanismParams::Gcm(GcmParams {
        iv_bits: 96,
        iv_buffer_len: generated_iv.len() as u64,
        tag_bits: 128,
        iv_presence: PointerBytes::from_legacy(&generated_iv, false),
        aad_presence: PointerBytes::from_legacy(b"aad", false),
    })));

    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut iv_buffer = [0_u8; 12];
    let mut aad = *b"aad";
    let mut params = CK_GCM_PARAMS {
        pIv: iv_buffer.as_mut_ptr(),
        ulIvLen: 0,
        ulIvBits: 96,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism = aes_gcm_mechanism(&mut params);

    let init_rv = unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_EncryptInit");

    let plaintext = b"hello";
    let mut size_len = 0;
    let size_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            plaintext.as_ptr() as CK_BYTE_PTR,
            plaintext.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut size_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_Encrypt(size query)");
    assert_eq!(size_len, plaintext.len() as CK_ULONG);
    assert_eq!(iv_buffer, [0; 12], "size query must not write into Init-scope memory");

    let mut ciphertext = [0_u8; 5];
    let mut ciphertext_len = ciphertext.len() as CK_ULONG;
    let encrypt_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            plaintext.as_ptr() as CK_BYTE_PTR,
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        )
    };

    daemon.backend.set_encrypt_exact_output(None);
    assert_eq!(encrypt_rv, CKR_OK as CK_RV, "C_Encrypt(data)");
    // W1-C6-01: no cross-call writeback — the data call leaves the
    // Init-scope buffer exactly as the size query left it (untouched).
    let ul_iv_len = params.ulIvLen;
    assert_eq!(ul_iv_len, 0, "W1-C6-01: C_Encrypt must not touch Init-scope params");
    assert_eq!(
        iv_buffer, [0; 12],
        "W1-C6-01: C_Encrypt must not write the IV into Init-scope caller memory"
    );
}

/// W1-C6-01 (use-after-scope leg): the `CK_GCM_PARAMS` and its `pIv` buffer
/// live on mapped pages that become inaccessible (`PROT_NONE`) once
/// `C_EncryptInit` returns — modelling a caller that freed that memory.
/// `C_Encrypt` must complete without touching them (a retained-pointer
/// writeback faults with SIGSEGV instead of returning).
#[cfg(unix)]
#[test]
fn gcm_encrypt_does_not_touch_released_init_params() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let generated_iv = vec![0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB];
    daemon.backend.set_encrypt_exact_output(Some(CkMechanismParams::Gcm(GcmParams {
        iv_bits: 96,
        iv_buffer_len: 12,
        tag_bits: 128,
        iv_presence: PointerBytes::from_legacy(&generated_iv, false),
        aad_presence: PointerBytes::from_legacy(b"aad", false),
    })));

    let page_len = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    assert!(page_len >= 4096, "suspicious page size {page_len}");
    let region_len = page_len * 2;
    // SAFETY: anonymous private mapping, page-aligned; checked for MAP_FAILED.
    let region = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            region_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(region, libc::MAP_FAILED, "mmap test region");
    // SAFETY: region is mapped and large enough; params on page 0, IV on page 1.
    let params_ptr = region as *mut CK_GCM_PARAMS;
    let iv_ptr = unsafe { (region as *mut u8).add(page_len) };
    let mut aad = *b"aad";
    unsafe {
        params_ptr.write(CK_GCM_PARAMS {
            pIv: iv_ptr,
            ulIvLen: 0,
            ulIvBits: 96,
            pAAD: aad.as_mut_ptr(),
            ulAADLen: aad.len() as CK_ULONG,
            ulTagBits: 128,
        });
        std::ptr::write_bytes(iv_ptr, 0, 12);
    }
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: params_ptr as CK_VOID_PTR,
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };

    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let init_rv = unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_EncryptInit");

    // The caller frees its Init-scope memory: any retained-pointer access
    // below faults instead of silently corrupting reused memory.
    // SAFETY: region is a live mapping of region_len bytes.
    let protect_rv = unsafe { libc::mprotect(region, region_len, libc::PROT_NONE) };
    assert_eq!(protect_rv, 0, "mprotect PROT_NONE test region");

    let plaintext = b"hello";
    let mut ciphertext = [0_u8; 5];
    let mut ciphertext_len = ciphertext.len() as CK_ULONG;
    let encrypt_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            plaintext.as_ptr() as CK_BYTE_PTR,
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        )
    };

    // Teardown: restore access before unmapping. Only reached when
    // `C_Encrypt` did not touch the released pages (on a SIGSEGV the process
    // dies here and the OS reclaims the mapping).
    // SAFETY: region is a live mapping of region_len bytes.
    let unprotect_rv =
        unsafe { libc::mprotect(region, region_len, libc::PROT_READ | libc::PROT_WRITE) };
    assert_eq!(unprotect_rv, 0, "mprotect restore test region");
    // SAFETY: region is a live mapping of region_len bytes.
    let unmap_rv = unsafe { libc::munmap(region, region_len) };
    assert_eq!(unmap_rv, 0, "munmap test region");

    daemon.backend.set_encrypt_exact_output(None);
    assert_eq!(encrypt_rv, CKR_OK as CK_RV, "C_Encrypt(data)");
    assert_eq!(ciphertext_len, plaintext.len() as CK_ULONG);
    assert_eq!(ciphertext, [0x2A, 0x27, 0x2E, 0x2E, 0x2D], "mock ciphertext");
}

#[test]
fn encrypt_init_null_mechanism_cancels_active_encrypt_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = aes_ecb_mechanism();

    let init_rv = unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_EncryptInit");

    let mut query_len = 0;
    let update_rv = unsafe {
        dispatch::general::c_encrypt_update(
            shim.session,
            b"cancel-me".as_ptr() as CK_BYTE_PTR,
            b"cancel-me".len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut query_len,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_EncryptUpdate(size query)");

    let cancel_rv =
        unsafe { dispatch::general::c_encrypt_init(shim.session, std::ptr::null_mut(), 0) };
    assert_eq!(cancel_rv, CKR_OK as CK_RV, "C_EncryptInit(NULL_PTR)");

    let mut out = [0_u8; 1];
    let mut out_len = out.len() as CK_ULONG;
    let final_rv =
        unsafe { dispatch::general::c_encrypt_final(shim.session, out.as_mut_ptr(), &mut out_len) };
    assert_eq!(
        final_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "C_EncryptFinal after NULL init cancellation"
    );
}

#[test]
fn decrypt_init_null_mechanism_cancels_active_decrypt_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = aes_ecb_mechanism();

    let init_rv = unsafe { dispatch::general::c_decrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_DecryptInit");

    let mut query_len = 0;
    let update_rv = unsafe {
        dispatch::general::c_decrypt_update(
            shim.session,
            b"cancel-me".as_ptr() as CK_BYTE_PTR,
            b"cancel-me".len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut query_len,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_DecryptUpdate(size query)");

    let cancel_rv =
        unsafe { dispatch::general::c_decrypt_init(shim.session, std::ptr::null_mut(), 0) };
    assert_eq!(cancel_rv, CKR_OK as CK_RV, "C_DecryptInit(NULL_PTR)");

    let mut out = [0_u8; 1];
    let mut out_len = out.len() as CK_ULONG;
    let final_rv =
        unsafe { dispatch::general::c_decrypt_final(shim.session, out.as_mut_ptr(), &mut out_len) };
    assert_eq!(
        final_rv, CKR_OPERATION_NOT_INITIALIZED as CK_RV,
        "C_DecryptFinal after NULL init cancellation"
    );
}

#[test]
fn exact_encrypt_size_query_returns_length() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = aes_ecb_mechanism();

    let init_rv = unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_EncryptInit");

    // MockBackend encrypt_impl returns xor_bytes(data): same length as input.
    let data = b"hello";
    // NULL output pointer = size query
    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut out_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_Encrypt(size query)");
    // MockBackend xor_bytes returns same-length output as input (5 bytes)
    assert_eq!(out_len, 5, "returned_len should be 5 for 5-byte input");

    let mut too_small = [0_u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    let too_small_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            too_small.as_mut_ptr(),
            &mut too_small_len,
        )
    };
    assert_eq!(too_small_rv, CKR_BUFFER_TOO_SMALL as CK_RV, "C_Encrypt(too small)");
    assert_eq!(too_small_len, 5, "too-small call should return required length");

    let mut out = [0_u8; 5];
    let mut data_len = out.len() as CK_ULONG;
    let data_rv = unsafe {
        dispatch::general::c_encrypt(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut data_len,
        )
    };
    assert_eq!(data_rv, CKR_OK as CK_RV, "C_Encrypt(data query)");
    assert_eq!(data_len, 5, "data query returned_len should be 5");
    assert_eq!(out, [0x2A, 0x27, 0x2E, 0x2E, 0x2D], "mock ciphertext");
}

#[test]
fn exact_encrypt_update_exact_fit_copies_bytes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = aes_ecb_mechanism();

    let init_rv = unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_EncryptInit");

    // MockBackend encrypt_update_impl: returns xor_bytes(part) = part ^ 0x42.
    let part: [u8; 3] = [0x01, 0x02, 0x03];
    let expected: [u8; 3] = [0x01 ^ 0x42, 0x02 ^ 0x42, 0x03 ^ 0x42];
    let mut out = [0_u8; 3];
    let mut out_len = out.len() as CK_ULONG;
    let update_rv = unsafe {
        dispatch::general::c_encrypt_update(
            shim.session,
            part.as_ptr() as CK_BYTE_PTR,
            part.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_EncryptUpdate");
    assert_eq!(out_len, 3, "returned_len should be 3");
    assert_eq!(out, expected, "encrypted bytes should equal part ^ 0x42");
}

#[test]
fn exact_decrypt_size_query_returns_length() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = aes_ecb_mechanism();

    let init_rv = unsafe { dispatch::general::c_decrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_DecryptInit");

    // MockBackend decrypt_impl returns xor_bytes(data): same length as input.
    let data = b"hello";
    // NULL output pointer = size query
    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_decrypt(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut out_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_Decrypt(size query)");
    // MockBackend xor_bytes returns same-length output as input (5 bytes)
    assert_eq!(out_len, 5, "returned_len should be 5 for 5-byte input");

    let mut too_small = [0_u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    let too_small_rv = unsafe {
        dispatch::general::c_decrypt(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            too_small.as_mut_ptr(),
            &mut too_small_len,
        )
    };
    assert_eq!(too_small_rv, CKR_BUFFER_TOO_SMALL as CK_RV, "C_Decrypt(too small)");
    assert_eq!(too_small_len, 5, "too-small call should return required length");

    let mut out = [0_u8; 5];
    let mut data_len = out.len() as CK_ULONG;
    let data_rv = unsafe {
        dispatch::general::c_decrypt(
            shim.session,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut data_len,
        )
    };
    assert_eq!(data_rv, CKR_OK as CK_RV, "C_Decrypt(data query)");
    assert_eq!(data_len, 5, "data query returned_len should be 5");
    assert_eq!(out, [0x2A, 0x27, 0x2E, 0x2E, 0x2D], "mock plaintext");
}

#[test]
fn exact_decrypt_update_exact_fit_copies_bytes() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = aes_ecb_mechanism();

    let init_rv = unsafe { dispatch::general::c_decrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_DecryptInit");

    // MockBackend decrypt_update_impl: returns xor_bytes(part) = part ^ 0x42.
    let part: [u8; 3] = [0x01, 0x02, 0x03];
    let expected: [u8; 3] = [0x01 ^ 0x42, 0x02 ^ 0x42, 0x03 ^ 0x42];
    let mut out = [0_u8; 3];
    let mut out_len = out.len() as CK_ULONG;
    let update_rv = unsafe {
        dispatch::general::c_decrypt_update(
            shim.session,
            part.as_ptr() as CK_BYTE_PTR,
            part.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    assert_eq!(update_rv, CKR_OK as CK_RV, "C_DecryptUpdate");
    assert_eq!(out_len, 3, "returned_len should be 3");
    assert_eq!(out, expected, "decrypted bytes should equal part ^ 0x42");
}

type CipherInitFn =
    unsafe extern "C" fn(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) -> CK_RV;
type CipherOutputFn = unsafe extern "C" fn(
    CK_SESSION_HANDLE,
    CK_BYTE_PTR,
    CK_ULONG,
    CK_BYTE_PTR,
    CK_ULONG_PTR,
) -> CK_RV;

fn assert_null_pul_len_terminates_cipher_operation(
    operation_name: &str,
    init: CipherInitFn,
    operation: CipherOutputFn,
) {
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = aes_ecb_mechanism();
    assert_eq!(
        unsafe { init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "{operation_name} init",
    );

    let daemon = TestDaemon::shared();
    let calls_before = daemon.backend.data_op_call_count();
    let input = *b"data";
    let mut output_sentinel = 0xA5;
    let rv = unsafe {
        operation(
            shim.session,
            input.as_ptr() as CK_BYTE_PTR,
            input.len() as CK_ULONG,
            &mut output_sentinel,
            std::ptr::null_mut(),
        )
    };

    assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV, "{operation_name} provider RV");
    assert_eq!(output_sentinel, 0xA5, "{operation_name} must not write output bytes");
    assert_eq!(
        daemon.backend.data_op_call_count(),
        calls_before + 1,
        "{operation_name} must reach the provider exactly once",
    );

    let mut mechanism = aes_ecb_mechanism();
    assert_eq!(
        unsafe { init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "{operation_name} must terminate the active provider operation",
    );
    assert_eq!(
        unsafe { init(shim.session, std::ptr::null_mut(), 0) },
        CKR_OK as CK_RV,
        "{operation_name} cleanup",
    );
}

#[test]
fn null_pul_len_encrypt_reaches_provider_once_and_terminates_operation() {
    let _guard = shim_state_test_guard();
    assert_null_pul_len_terminates_cipher_operation(
        "C_Encrypt",
        dispatch::general::c_encrypt_init,
        dispatch::general::c_encrypt,
    );
}

#[test]
fn null_pul_len_encrypt_update_reaches_provider_once_and_terminates_operation() {
    let _guard = shim_state_test_guard();
    assert_null_pul_len_terminates_cipher_operation(
        "C_EncryptUpdate",
        dispatch::general::c_encrypt_init,
        dispatch::general::c_encrypt_update,
    );
}

#[test]
fn null_pul_len_decrypt_reaches_provider_once_and_terminates_operation() {
    let _guard = shim_state_test_guard();
    assert_null_pul_len_terminates_cipher_operation(
        "C_Decrypt",
        dispatch::general::c_decrypt_init,
        dispatch::general::c_decrypt,
    );
}

#[test]
fn null_pul_len_decrypt_update_reaches_provider_once_and_terminates_operation() {
    let _guard = shim_state_test_guard();
    assert_null_pul_len_terminates_cipher_operation(
        "C_DecryptUpdate",
        dispatch::general::c_decrypt_init,
        dispatch::general::c_decrypt_update,
    );
}

#[test]
fn null_pul_len_sign_message_next_remains_a_feed_call() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();
    assert_eq!(
        unsafe { dispatch::general::c_message_sign_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "C_MessageSignInit",
    );

    let daemon = TestDaemon::shared();
    let data_calls_before = daemon.backend.data_op_call_count();
    let parameter_calls_before = daemon.backend.message_parameter_call_count();
    let data = *b"more";
    let mut signature_canary = 0xA5;

    let rv = unsafe {
        dispatch::general::c_sign_message_next(
            shim.session,
            std::ptr::null_mut(),
            0,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            &mut signature_canary,
            std::ptr::null_mut(),
        )
    };

    assert_eq!(rv, CKR_OK as CK_RV, "C_SignMessageNext(feed)");
    assert_eq!(signature_canary, 0xA5, "feed call must not write signature bytes");
    assert_eq!(
        daemon.backend.data_op_call_count(),
        data_calls_before + 1,
        "feed call must reach the provider exactly once",
    );
    assert_eq!(
        daemon.backend.message_parameter_call_count(),
        parameter_calls_before + 1,
        "feed call must use the parameter round-trip contract",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Sign),
        Some(MessageParameterShape::Classic { mechanism: CkMechanismType::RSA_PKCS.0 }),
        "feed call must keep the message-sign operation active",
    );
}

#[test]
fn verify_message_next_null_signature_nonzero_len_returns_arguments_bad() {
    // S1 defect 3 regression pin: a NULL signature with a nonzero claimed
    // length is a malformed feed probe. The shim must preserve the shape in
    // transit (finality still derives from pointer presence) so the backend
    // answers exactly as direct — the strict mock answers ARGUMENTS_BAD —
    // instead of normalizing the call to a well-shaped empty feed (OK).
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();
    assert_eq!(
        unsafe { dispatch::general::c_message_verify_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "C_MessageVerifyInit",
    );

    let daemon = TestDaemon::shared();
    let data_calls_before = daemon.backend.data_op_call_count();
    let data = *b"more-data-part!!";
    let rv = unsafe {
        dispatch::general::c_verify_message_next(
            shim.session,
            std::ptr::null_mut(),
            0,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            8,
        )
    };

    assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV, "NULL-signature/nonzero-length probe");
    assert_eq!(
        daemon.backend.data_op_call_count(),
        data_calls_before + 2,
        "malformed probe must reach the provider (data + signature resolve)",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Verify),
        Some(MessageParameterShape::Classic { mechanism: CkMechanismType::RSA_PKCS.0 }),
        "backend-origin rejection must keep the verify operation active",
    );
}

#[test]
fn verify_message_next_null_signature_zero_len_remains_a_feed_call() {
    // S1 defect 3 well-shaped guard: (NULL, 0) is the canonical feed call —
    // the shape-preservation fix must not disturb it.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();
    assert_eq!(
        unsafe { dispatch::general::c_message_verify_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "C_MessageVerifyInit",
    );

    let daemon = TestDaemon::shared();
    let data_calls_before = daemon.backend.data_op_call_count();
    let data = *b"more-data-part!!";
    let rv = unsafe {
        dispatch::general::c_verify_message_next(
            shim.session,
            std::ptr::null_mut(),
            0,
            data.as_ptr() as CK_BYTE_PTR,
            data.len() as CK_ULONG,
            std::ptr::null_mut(),
            0,
        )
    };

    assert_eq!(rv, CKR_OK as CK_RV, "C_VerifyMessageNext(feed)");
    assert_eq!(
        daemon.backend.data_op_call_count(),
        data_calls_before + 2,
        "feed call must reach the provider (data + signature resolve)",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Verify),
        Some(MessageParameterShape::Classic { mechanism: CkMechanismType::RSA_PKCS.0 }),
        "feed call must keep the message-verify operation active",
    );
}

#[test]
fn verify_message_null_data_nonzero_len_returns_arguments_bad() {
    // S1 defect 3 general-shape pin: NULL/nonzero input shapes are preserved
    // end to end by classify_input plus the null_len wire fields (the
    // S1-era read_input_slice erasure is gone), so a one-shot NULL-data
    // probe draws the backend's ARGUMENTS_BAD exactly as direct.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();
    assert_eq!(
        unsafe { dispatch::general::c_message_verify_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "C_MessageVerifyInit",
    );

    let signature = [0x5a_u8; 4];
    let rv = unsafe {
        dispatch::general::c_verify_message(
            shim.session,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            8,
            signature.as_ptr() as CK_BYTE_PTR,
            signature.len() as CK_ULONG,
        )
    };

    assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV, "NULL-data/nonzero-length probe");
}

#[test]
fn sign_message_next_feed_null_data_nonzero_len_returns_arguments_bad() {
    // S1 defect 3 general-shape pin for the Next feed path: the feed data
    // part is classified, so a NULL-data/nonzero-length feed probe reaches
    // the backend intact and draws ARGUMENTS_BAD exactly as direct.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();
    assert_eq!(
        unsafe { dispatch::general::c_message_sign_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "C_MessageSignInit",
    );

    let mut signature_canary = 0xA5;
    let rv = unsafe {
        dispatch::general::c_sign_message_next(
            shim.session,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            8,
            &mut signature_canary,
            std::ptr::null_mut(),
        )
    };

    assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV, "NULL-data/nonzero-length feed probe");
    assert_eq!(signature_canary, 0xA5, "rejected feed call must not write signature bytes");
}

#[test]
fn exact_wrap_key_size_query_returns_length() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let wrapping_key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    // NULL output pointer = size query
    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_wrap_key(
            shim.session,
            &mut mechanism,
            wrapping_key,
            key,
            std::ptr::null_mut(),
            &mut out_len,
        )
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_WrapKey(size query)");
    // MockBackend wrap_key returns MOCK_WRAP_OUTPUT = [0xDE, 0xAD, 0xBE, 0xEF] = 4 bytes
    assert_eq!(out_len, 4, "returned_len should be 4 for mock wrap output");
}

#[test]
fn exact_get_operation_state_size_query_returns_length() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    let mut mechanism = rsa_pkcs_mechanism();

    // Start a multi-part sign operation so there is operation state to retrieve
    let init_rv = unsafe { dispatch::general::c_sign_init(shim.session, &mut mechanism, key) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_SignInit");

    // NULL output pointer = size query
    let mut out_len: CK_ULONG = 0;
    let size_rv = unsafe {
        dispatch::general::c_get_operation_state(shim.session, std::ptr::null_mut(), &mut out_len)
    };
    assert_eq!(size_rv, CKR_OK as CK_RV, "C_GetOperationState(size query)");
    assert_eq!(out_len, MOCK_STATE_LEN);
}

// =========================================================================
// Track C: ParameterOutputExact RPC tests
// =========================================================================

#[test]
fn exact_encrypt_message_size_query_returns_length() {
    // MockBackend now implements encrypt_message_exact (delegates to encrypt_impl).
    // encrypt_impl requires an active message Encrypt operation, so first we
    // call MessageEncryptInit, then verify the exact RPC size-query result.
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");

        // Set up an active message-encrypt operation so the mock can process the call.
        let mechanism = pkcs11_proxy_ng_types::CkMechanism {
            mechanism_type: CkMechanismType::AES_ECB,
            params: None,
        };
        let key = client.create_object(session, Some(&[])).await.expect("C_CreateObject");
        client
            .message_encrypt_init(session, Some(&mechanism), None, key)
            .await
            .expect("C_MessageEncryptInit");

        let output_spec =
            CkOutputBufferSpec { buffer_present: false, buffer_len: 0, length_pointer_null: false };
        let param_out_spec =
            CkParameterRoundtripSpec { buffer_present: false, buffer_len: 0, value: None };

        let result = client
            .parameter_output_exact(
                session,
                ParameterOutputFunction::EncryptMessage,
                &output_spec,
                CkInBuf::Bytes(b"plaintext"),
                CkInBuf::Bytes(b"aad"),
                &[],
                &param_out_spec,
                0,
                None,
                0,
                0,
                None,
            )
            .await;

        // MockBackend now returns OK with data — size query should yield length.
        match result {
            Ok((output_result, _param_result, _)) => {
                assert_eq!(
                    output_result.ck_rv,
                    CkRv::OK,
                    "encrypt_message_exact size query should return OK from mock backend"
                );
                // Size query: value is None, returned_len > 0.
                assert!(output_result.value.is_none(), "size query should not return data");
                assert!(
                    output_result.returned_len > Some(0),
                    "size query should return a positive length"
                );
            }
            Err(rv) => {
                panic!("encrypt_message_exact unexpectedly failed with {rv:?}");
            }
        }

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn exact_wrap_key_authenticated_size_query_returns_length() {
    // MockBackend now implements wrap_key_authenticated_exact (delegates to wrap_key_impl).
    // Size query should return OK with the wrapped-key length.
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");

        let wrapping_key = client.create_object(session, Some(&[])).await.expect("C_CreateObject");
        let key = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        let output_spec =
            CkOutputBufferSpec { buffer_present: false, buffer_len: 0, length_pointer_null: false };
        let param_out_spec = CkParameterRoundtripSpec {
            buffer_present: true,
            buffer_len: 16,
            value: Some(vec![0xBB; 16].into()),
        };

        let mechanism = pkcs11_proxy_ng_types::CkMechanism {
            mechanism_type: CkMechanismType::AES_ECB,
            params: None,
        };

        let result = client
            .parameter_output_exact(
                session,
                ParameterOutputFunction::WrapKeyAuthenticated,
                &output_spec,
                CkInBuf::Bytes(&[]),
                CkInBuf::Bytes(b"aad_data"),
                &[0xBB; 16],
                &param_out_spec,
                0,
                Some(&mechanism),
                wrapping_key.0,
                key.0,
                None,
            )
            .await;

        // MockBackend now returns OK with wrapped key bytes.
        match result {
            Ok((output_result, _param_result, _)) => {
                assert_eq!(
                    output_result.ck_rv,
                    CkRv::OK,
                    "wrap_key_authenticated_exact size query should return OK from mock"
                );
                // Size query: value is None, returned_len > 0.
                assert!(output_result.value.is_none(), "size query should not return data");
                assert!(
                    output_result.returned_len > Some(0),
                    "size query should return a positive length"
                );
            }
            Err(rv) => {
                panic!("wrap_key_authenticated_exact unexpectedly failed with {rv:?}");
            }
        }

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn null_output_length_parameter_rpc_preserves_exact_provider_rv() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");
        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let wrapping_key = client.create_object(session, Some(&[])).await.expect("C_CreateObject");
        let key = client.create_object(session, Some(&[])).await.expect("C_CreateObject");
        let output_spec =
            CkOutputBufferSpec { buffer_present: true, buffer_len: 0, length_pointer_null: true };
        let parameter_spec =
            CkParameterRoundtripSpec { buffer_present: false, buffer_len: 0, value: None };
        let mechanism = pkcs11_proxy_ng_types::CkMechanism {
            mechanism_type: CkMechanismType::AES_ECB,
            params: None,
        };

        let result = client
            .parameter_output_exact(
                session,
                ParameterOutputFunction::WrapKeyAuthenticated,
                &output_spec,
                CkInBuf::Bytes(&[]),
                CkInBuf::Bytes(b"aad"),
                &[],
                &parameter_spec,
                0,
                Some(&mechanism),
                wrapping_key.0,
                key.0,
                None,
            )
            .await;

        let (output, _, _) = result.expect("completed native result remains an envelope");
        assert_eq!(output.ck_rv, CkRv::ARGUMENTS_BAD);
        assert_eq!(output.returned_len, None);

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

// =========================================================================
// Track C Task 2: EncapsulateKeyExact RPC tests
// =========================================================================

#[test]
fn exact_encapsulate_key_size_query_returns_length() {
    // Size query: NULL pCiphertext.  MockBackend now implements encapsulate_key
    // returning 8-byte synthetic ciphertext.  The exact path should report the
    // required length without creating a key (phKey unchanged).
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    // Create an object to serve as the public key handle so that
    // resolve_session_and_key succeeds (otherwise KEY_HANDLE_INVALID).
    let public_key = create_object(shim.session);
    let mut mechanism = generic_mechanism();

    let mut out_len: CK_ULONG = 0;
    let mut key_handle: CK_OBJECT_HANDLE = CK_INVALID_HANDLE;
    let rv = unsafe {
        dispatch::general::c_encapsulate_key(
            shim.session,
            &mut mechanism,
            public_key,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(), // NULL ciphertext = size query
            &mut out_len,
            &mut key_handle,
        )
    };
    assert_eq!(rv, CKR_OK as CK_RV, "C_EncapsulateKey(size query) should return CKR_OK");
    assert_eq!(out_len, 8, "expected ciphertext length of 8 from mock");
    // Size query must NOT create a key — phKey should remain unchanged.
    assert_eq!(key_handle, CK_INVALID_HANDLE, "phKey must remain unchanged on size query");
}

#[test]
fn exact_encapsulate_key_data_query_returns_ciphertext_and_handle() {
    // Data query: buffer of correct size (8 bytes).  Should fill the buffer
    // with mock ciphertext and set phKey to a non-zero handle.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let public_key = create_object(shim.session);
    let mut mechanism = generic_mechanism();

    let mut buf = [0u8; 8];
    let mut out_len: CK_ULONG = buf.len() as CK_ULONG;
    let mut key_handle: CK_OBJECT_HANDLE = CK_INVALID_HANDLE;
    let rv = unsafe {
        dispatch::general::c_encapsulate_key(
            shim.session,
            &mut mechanism,
            public_key,
            std::ptr::null_mut(),
            0,
            buf.as_mut_ptr(),
            &mut out_len,
            &mut key_handle,
        )
    };
    assert_eq!(rv, CKR_OK as CK_RV, "C_EncapsulateKey(data query) should return CKR_OK");
    assert_eq!(out_len, 8, "returned ciphertext length");
    assert_eq!(
        buf,
        [0xCA, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD, 0xBE, 0xEF],
        "ciphertext should match mock output"
    );
    assert_ne!(key_handle, CK_INVALID_HANDLE, "phKey must be set to a non-zero handle");
}

#[test]
fn exact_encapsulate_key_too_small_buffer() {
    // Buffer too small: 4 bytes provided but mock needs 8.  Should return
    // CKR_BUFFER_TOO_SMALL, report the required size, and NOT create a key.
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let public_key = create_object(shim.session);
    let mut mechanism = generic_mechanism();

    let mut buf = [0u8; 4];
    let mut out_len: CK_ULONG = buf.len() as CK_ULONG;
    let mut key_handle: CK_OBJECT_HANDLE = CK_INVALID_HANDLE;
    let rv = unsafe {
        dispatch::general::c_encapsulate_key(
            shim.session,
            &mut mechanism,
            public_key,
            std::ptr::null_mut(),
            0,
            buf.as_mut_ptr(),
            &mut out_len,
            &mut key_handle,
        )
    };
    assert_eq!(
        rv, CKR_BUFFER_TOO_SMALL as CK_RV,
        "C_EncapsulateKey(too small) should return CKR_BUFFER_TOO_SMALL"
    );
    assert_eq!(out_len, 8, "required ciphertext length should be reported");
    // Buffer-too-small must NOT create a key — phKey should remain unchanged.
    assert_eq!(key_handle, CK_INVALID_HANDLE, "phKey must remain unchanged on buffer-too-small");
}

#[test]
fn null_pul_len_encapsulate_key_preserves_output_and_handle_cells() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let public_key = create_object(shim.session);
    let mut mechanism = generic_mechanism();
    let mut output_sentinel = 0xA5;
    let mut key_handle = CK_INVALID_HANDLE;

    let rv = unsafe {
        dispatch::general::c_encapsulate_key(
            shim.session,
            &mut mechanism,
            public_key,
            std::ptr::null_mut(),
            0,
            &mut output_sentinel,
            std::ptr::null_mut(),
            &mut key_handle,
        )
    };

    assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV);
    assert_eq!(output_sentinel, 0xA5);
    assert_eq!(key_handle, CK_INVALID_HANDLE);
}

// =========================================================================
// Track C Task 3: Nested CKF_ARRAY_ATTRIBUTE tests
// =========================================================================

/// The raw CKA_WRAP_TEMPLATE constant (CKF_ARRAY_ATTRIBUTE | 0x211).
pub(super) const CKA_WRAP_TEMPLATE_RAW: CK_ATTRIBUTE_TYPE = 0x4000_0211;

#[test]
fn nested_template_attribute_size_query() {
    // Size query: pValue=NULL for an attribute with CKF_ARRAY_ATTRIBUTE.
    // Expected: returned_len = nested_count * size_of::<CK_ATTRIBUTE>()
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    let backend_object = backend_object_handle(daemon, object);

    // Register a nested template with 2 sub-attributes
    daemon.backend.set_attribute(
        backend_object,
        CkAttributeType::WRAP_TEMPLATE,
        MockAttributeSlot::NestedTemplate(vec![
            (
                CkAttributeType::CLASS,
                MockAttributeSlot::Value(CkAttributeValue::Ulong(3)), // CKO_SECRET_KEY
            ),
            (
                CkAttributeType::KEY_TYPE,
                MockAttributeSlot::Value(CkAttributeValue::Ulong(31)), // CKK_AES
            ),
        ]),
    );

    // Size query: pValue=NULL
    let mut attr =
        CK_ATTRIBUTE { type_: CKA_WRAP_TEMPLATE_RAW, pValue: std::ptr::null_mut(), ulValueLen: 0 };

    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, object, &mut attr, 1) };
    assert_eq!(rv, CKR_OK as CK_RV, "size query should succeed");

    let expected_len = 2 * std::mem::size_of::<CK_ATTRIBUTE>();
    assert_eq!(
        attr.ulValueLen as usize, expected_len,
        "returned_len should be 2 * size_of::<CK_ATTRIBUTE>()"
    );
}

#[test]
fn nested_template_attribute_data_query() {
    // Data query: pValue points to a CK_ATTRIBUTE[2] with sub-buffers.
    // After the call, sub-attribute types/values should match the mock.
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    let backend_object = backend_object_handle(daemon, object);

    let class_value: u64 = 3; // CKO_SECRET_KEY
    let key_type_value: u64 = 31; // CKK_AES

    daemon.backend.set_attribute(
        backend_object,
        CkAttributeType::WRAP_TEMPLATE,
        MockAttributeSlot::NestedTemplate(vec![
            (
                CkAttributeType::CLASS,
                MockAttributeSlot::Value(CkAttributeValue::Ulong(class_value)),
            ),
            (
                CkAttributeType::KEY_TYPE,
                MockAttributeSlot::Value(CkAttributeValue::Ulong(key_type_value)),
            ),
        ]),
    );

    // Allocate sub-attribute buffers (CK_ULONG = 8 bytes on 64-bit)
    let ulong_size = std::mem::size_of::<CK_ULONG>();
    let mut class_buf = vec![0u8; ulong_size];
    let mut key_type_buf = vec![0u8; ulong_size];

    let mut sub_attrs = [
        CK_ATTRIBUTE {
            type_: 0, // ignored on input per spec
            pValue: class_buf.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: ulong_size as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: 0,
            pValue: key_type_buf.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: ulong_size as CK_ULONG,
        },
    ];

    let mut attr = CK_ATTRIBUTE {
        type_: CKA_WRAP_TEMPLATE_RAW,
        pValue: sub_attrs.as_mut_ptr() as CK_VOID_PTR,
        ulValueLen: (sub_attrs.len() * std::mem::size_of::<CK_ATTRIBUTE>()) as CK_ULONG,
    };

    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, object, &mut attr, 1) };
    assert_eq!(rv, CKR_OK as CK_RV, "data query should succeed");

    // Verify sub-attribute types were set on output
    let (sub0_type, sub1_type) = (sub_attrs[0].type_, sub_attrs[1].type_);
    assert_eq!(
        sub0_type,
        CkAttributeType::CLASS.0 as CK_ATTRIBUTE_TYPE,
        "sub-attr[0] type should be CKA_CLASS"
    );
    assert_eq!(
        sub1_type,
        CkAttributeType::KEY_TYPE.0 as CK_ATTRIBUTE_TYPE,
        "sub-attr[1] type should be CKA_KEY_TYPE"
    );

    // Verify sub-attribute values
    let returned_class = CK_ULONG::from_ne_bytes(class_buf[..ulong_size].try_into().unwrap());
    let returned_key_type = CK_ULONG::from_ne_bytes(key_type_buf[..ulong_size].try_into().unwrap());
    assert_eq!(returned_class, class_value as CK_ULONG, "CLASS value");
    assert_eq!(returned_key_type, key_type_value as CK_ULONG, "KEY_TYPE value");
}

#[test]
fn nested_template_attribute_sub_size_query() {
    // Data query where sub-attributes have pValue=NULL (sub size query).
    // The outer template has 2 entries, but sub pValue is null.
    // Expected: sub ulValueLen is set to the data size, no data copied.
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    let backend_object = backend_object_handle(daemon, object);

    daemon.backend.set_attribute(
        backend_object,
        CkAttributeType::WRAP_TEMPLATE,
        MockAttributeSlot::NestedTemplate(vec![
            (CkAttributeType::CLASS, MockAttributeSlot::Value(CkAttributeValue::Ulong(3))),
            (
                CkAttributeType::LABEL,
                MockAttributeSlot::Value(CkAttributeValue::String("mykey".into())),
            ),
        ]),
    );

    // Sub-attributes with pValue=NULL (size query for each sub-attr)
    let mut sub_attrs = [
        CK_ATTRIBUTE { type_: 0, pValue: std::ptr::null_mut(), ulValueLen: 0 },
        CK_ATTRIBUTE { type_: 0, pValue: std::ptr::null_mut(), ulValueLen: 0 },
    ];

    let mut attr = CK_ATTRIBUTE {
        type_: CKA_WRAP_TEMPLATE_RAW,
        pValue: sub_attrs.as_mut_ptr() as CK_VOID_PTR,
        ulValueLen: (sub_attrs.len() * std::mem::size_of::<CK_ATTRIBUTE>()) as CK_ULONG,
    };

    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, object, &mut attr, 1) };
    assert_eq!(rv, CKR_OK as CK_RV, "sub size query should succeed");

    // Verify types were set
    let (sub0_type, sub1_type) = (sub_attrs[0].type_, sub_attrs[1].type_);
    assert_eq!(sub0_type, CkAttributeType::CLASS.0 as CK_ATTRIBUTE_TYPE);
    assert_eq!(sub1_type, CkAttributeType::LABEL.0 as CK_ATTRIBUTE_TYPE);

    // Verify returned lengths
    let ulong_size = std::mem::size_of::<CK_ULONG>();
    assert_eq!(sub_attrs[0].ulValueLen as usize, ulong_size, "CLASS size");
    assert_eq!(sub_attrs[1].ulValueLen as usize, 5, "LABEL size = len('mykey')");
}

#[test]
fn nested_template_attribute_sub_buffer_too_small_preserves_partial_outputs() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let object = create_object(shim.session);
    let backend_object = backend_object_handle(daemon, object);

    let class_value: u64 = 3;
    daemon.backend.set_attribute(
        backend_object,
        CkAttributeType::WRAP_TEMPLATE,
        MockAttributeSlot::NestedTemplate(vec![
            (
                CkAttributeType::CLASS,
                MockAttributeSlot::Value(CkAttributeValue::Ulong(class_value)),
            ),
            (
                CkAttributeType::LABEL,
                MockAttributeSlot::Value(CkAttributeValue::String("mykey".into())),
            ),
        ]),
    );

    let ulong_size = std::mem::size_of::<CK_ULONG>();
    let mut class_buf = vec![0xAA_u8; ulong_size];
    let mut short_label_buf = [0xBB_u8; 2];
    let mut sub_attrs = [
        CK_ATTRIBUTE {
            type_: 0,
            pValue: class_buf.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: ulong_size as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: 0,
            pValue: short_label_buf.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: short_label_buf.len() as CK_ULONG,
        },
    ];

    let mut attr = CK_ATTRIBUTE {
        type_: CKA_WRAP_TEMPLATE_RAW,
        pValue: sub_attrs.as_mut_ptr() as CK_VOID_PTR,
        ulValueLen: (sub_attrs.len() * std::mem::size_of::<CK_ATTRIBUTE>()) as CK_ULONG,
    };

    let rv =
        unsafe { dispatch::general::c_get_attribute_value(shim.session, object, &mut attr, 1) };

    assert_eq!(rv, CKR_BUFFER_TOO_SMALL as CK_RV);
    assert_eq!(
        attr.ulValueLen as usize,
        sub_attrs.len() * std::mem::size_of::<CK_ATTRIBUTE>(),
        "outer array length should still reflect the backend template size",
    );
    let sub0_type = sub_attrs[0].type_;
    assert_eq!(sub0_type, CkAttributeType::CLASS.0 as CK_ATTRIBUTE_TYPE);
    assert_eq!(sub_attrs[0].ulValueLen as usize, ulong_size);
    assert_eq!(
        CK_ULONG::from_ne_bytes(class_buf[..ulong_size].try_into().unwrap()),
        class_value as CK_ULONG
    );
    let (sub1_type, sub1_len) = (sub_attrs[1].type_, sub_attrs[1].ulValueLen);
    assert_eq!(sub1_type, CkAttributeType::LABEL.0 as CK_ATTRIBUTE_TYPE);
    assert_eq!(sub1_len, CK_UNAVAILABLE_INFORMATION);
    assert_eq!(short_label_buf, [0xBB; 2], "too-small nested buffer must not be copied");
}

#[test]
fn raw_client_nested_template_size_query() {
    // Test the raw client path for nested template size query
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let object = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        daemon.backend.set_attribute(
            object,
            CkAttributeType::WRAP_TEMPLATE,
            MockAttributeSlot::NestedTemplate(vec![
                (CkAttributeType::CLASS, MockAttributeSlot::Value(CkAttributeValue::Ulong(3))),
                (CkAttributeType::KEY_TYPE, MockAttributeSlot::Value(CkAttributeValue::Ulong(31))),
            ]),
        );

        // Size query: buffer_present=false, no nested sub-queries
        let (rv, results) = client
            .get_attribute_value_exact(
                session,
                object,
                Some(&[CkAttributeQuery {
                    attr_type: CkAttributeType::WRAP_TEMPLATE,
                    buffer_present: false,
                    buffer_len: 0,
                    nested: None,
                }]),
            )
            .await
            .expect("GetAttributeValueExact RPC");

        assert_eq!(rv, CkRv::OK);
        assert_eq!(results.len(), 1);
        let expected_len = (2 * std::mem::size_of::<cryptoki_sys::CK_ATTRIBUTE>()) as u64;
        assert_eq!(results[0].returned_len, expected_len);
        assert!(results[0].value.is_none());
        assert!(results[0].nested.is_none());

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

#[test]
fn raw_client_nested_template_data_query() {
    // Test the raw client path for nested template data query with sub-buffers
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::start(MockAbi::host());

    daemon.block_on(async {
        let mut client = Pkcs11Client::connect(&daemon.endpoint).await.expect("connect client");
        client.initialize().await.expect("C_Initialize");

        let slot = client.get_slot_list(false).await.expect("C_GetSlotList")[0];
        let session =
            client.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.expect("C_OpenSession");
        let object = client.create_object(session, Some(&[])).await.expect("C_CreateObject");

        let class_value: u64 = 3;
        let key_type_value: u64 = 31;

        daemon.backend.set_attribute(
            object,
            CkAttributeType::WRAP_TEMPLATE,
            MockAttributeSlot::NestedTemplate(vec![
                (
                    CkAttributeType::CLASS,
                    MockAttributeSlot::Value(CkAttributeValue::Ulong(class_value)),
                ),
                (
                    CkAttributeType::KEY_TYPE,
                    MockAttributeSlot::Value(CkAttributeValue::Ulong(key_type_value)),
                ),
            ]),
        );

        let ulong_size = std::mem::size_of::<cryptoki_sys::CK_ULONG>() as u64;
        let ck_attr_size = std::mem::size_of::<cryptoki_sys::CK_ATTRIBUTE>() as u64;

        // Data query with nested sub-queries (sub-buffers present)
        let (rv, results) = client
            .get_attribute_value_exact(
                session,
                object,
                Some(&[CkAttributeQuery {
                    attr_type: CkAttributeType::WRAP_TEMPLATE,
                    buffer_present: true,
                    buffer_len: 2 * ck_attr_size,
                    nested: Some(vec![
                        CkAttributeQuery {
                            attr_type: CkAttributeType::CLASS,
                            buffer_present: true,
                            buffer_len: ulong_size,
                            nested: None,
                        },
                        CkAttributeQuery {
                            attr_type: CkAttributeType::KEY_TYPE,
                            buffer_present: true,
                            buffer_len: ulong_size,
                            nested: None,
                        },
                    ]),
                }]),
            )
            .await
            .expect("GetAttributeValueExact RPC");

        assert_eq!(rv, CkRv::OK);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].returned_len, 2 * ck_attr_size);

        let nested = results[0].nested.as_ref().expect("should have nested results");
        assert_eq!(nested.len(), 2);

        assert_eq!(nested[0].attr_type, CkAttributeType::CLASS);
        assert_eq!(nested[0].returned_len, ulong_size);
        let class_bytes = nested[0].value.as_ref().expect("CLASS value");
        assert!(
            class_bytes.expose(|raw| raw == encode_native_ulong(class_value, ulong_size as usize))
        );

        assert_eq!(nested[1].attr_type, CkAttributeType::KEY_TYPE);
        assert_eq!(nested[1].returned_len, ulong_size);
        let key_type_bytes = nested[1].value.as_ref().expect("KEY_TYPE value");
        assert!(
            key_type_bytes
                .expose(|raw| raw == encode_native_ulong(key_type_value, ulong_size as usize))
        );

        client.close_session(session).await.expect("C_CloseSession");
        client.finalize().await.expect("C_Finalize");
    });
}

// ---------------------------------------------------------------------------
// Track D Task 1 — lower-risk output/count API audits
// ---------------------------------------------------------------------------

#[test]
fn slot_list_count_only_returns_correct_count() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    // Count-only call: pSlotList == NULL
    let mut count: CK_ULONG = 0;
    let rv =
        unsafe { dispatch::general::c_get_slot_list(CK_FALSE, std::ptr::null_mut(), &mut count) };
    assert_eq!(rv, CKR_OK as CK_RV, "C_GetSlotList(count-only)");
    // MockBackend is initialised with two slots (CkSlotId(0), CkSlotId(1)).
    assert_eq!(count, 2, "expected 2 slots from MockBackend");

    // Second count-only call with a pre-filled count value — the input value
    // "has no meaning" per spec and should be overwritten.
    let mut count2: CK_ULONG = 999;
    let rv2 =
        unsafe { dispatch::general::c_get_slot_list(CK_FALSE, std::ptr::null_mut(), &mut count2) };
    assert_eq!(rv2, CKR_OK as CK_RV, "C_GetSlotList(count-only #2)");
    assert_eq!(count2, 2, "count should be overwritten regardless of input");

    // Verify that passing a sufficiently large buffer returns the actual slot
    let mut slots = vec![CK_INVALID_HANDLE; count as usize];
    let mut fetch_count = count;
    let rv3 = unsafe {
        dispatch::general::c_get_slot_list(CK_FALSE, slots.as_mut_ptr(), &mut fetch_count)
    };
    assert_eq!(rv3, CKR_OK as CK_RV, "C_GetSlotList(fill)");
    assert_eq!(fetch_count, count, "fill count should match count-only count");
    assert_ne!(slots[0], CK_INVALID_HANDLE, "slot ID should be populated");

    drop(shim);
}

#[test]
fn slot_list_too_small_buffer_returns_buffer_too_small() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    // First, get the actual count.
    let mut count: CK_ULONG = 0;
    let rv =
        unsafe { dispatch::general::c_get_slot_list(CK_FALSE, std::ptr::null_mut(), &mut count) };
    assert_eq!(rv, CKR_OK as CK_RV);
    assert!(count >= 1, "need at least 1 slot for this test");

    // Now call with a buffer that is too small (size 0).
    let mut slots = vec![0 as CK_SLOT_ID; 0];
    let mut too_small_count: CK_ULONG = 0;
    let rv2 = unsafe {
        dispatch::general::c_get_slot_list(CK_FALSE, slots.as_mut_ptr(), &mut too_small_count)
    };
    assert_eq!(rv2, CKR_BUFFER_TOO_SMALL as CK_RV, "expected CKR_BUFFER_TOO_SMALL");
    // Spec: *pulCount is set to hold the number of slots in either case.
    assert_eq!(too_small_count, count, "*pulCount must be set to actual count on BUFFER_TOO_SMALL");

    drop(shim);
}

#[test]
fn mechanism_list_count_reflects_filtered_count() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    // Count-only call for mechanisms on slot 0.
    let mut count: CK_ULONG = 0;
    let rv = unsafe {
        dispatch::general::c_get_mechanism_list(shim.slot_id, std::ptr::null_mut(), &mut count)
    };
    assert_eq!(rv, CKR_OK as CK_RV, "C_GetMechanismList(count-only)");
    // MockBackend has 5 mechanisms: SHA256, RSA_PKCS, AES_ECB, AES_GCM, AES_KEY_GEN.
    // Default registry is Transparent mode, so all 4 pass through.
    assert_eq!(count, 5, "expected 5 mechanisms from MockBackend (transparent mode)");

    // Fetch into a correctly sized buffer.
    let mut mechs = vec![0 as CK_MECHANISM_TYPE; count as usize];
    let mut fill_count = count;
    let rv2 = unsafe {
        dispatch::general::c_get_mechanism_list(shim.slot_id, mechs.as_mut_ptr(), &mut fill_count)
    };
    assert_eq!(rv2, CKR_OK as CK_RV, "C_GetMechanismList(fill)");
    assert_eq!(fill_count, count, "fill count should match count-only count");

    // Buffer-too-small: pass a buffer smaller than the actual count.
    let mut small_mechs = vec![0 as CK_MECHANISM_TYPE; 0];
    let mut small_count: CK_ULONG = 0;
    let rv3 = unsafe {
        dispatch::general::c_get_mechanism_list(
            shim.slot_id,
            small_mechs.as_mut_ptr(),
            &mut small_count,
        )
    };
    assert_eq!(rv3, CKR_BUFFER_TOO_SMALL as CK_RV, "expected CKR_BUFFER_TOO_SMALL");
    assert_eq!(
        small_count, count,
        "*pulCount must be set to actual (post-filter) count on BUFFER_TOO_SMALL"
    );

    drop(shim);
}

#[test]
fn find_objects_honors_max_count() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    // C_FindObjectsInit with an empty template (find all objects).
    let init_rv =
        unsafe { dispatch::general::c_find_objects_init(shim.session, std::ptr::null_mut(), 0) };
    assert_eq!(init_rv, CKR_OK as CK_RV, "C_FindObjectsInit");

    // Call C_FindObjects with max_count=5 — MockBackend returns 0 objects.
    let mut objects = [CK_INVALID_HANDLE; 5];
    let mut found_count: CK_ULONG = 99; // deliberately non-zero
    let find_rv = unsafe {
        dispatch::general::c_find_objects(shim.session, objects.as_mut_ptr(), 5, &mut found_count)
    };
    assert_eq!(find_rv, CKR_OK as CK_RV, "C_FindObjects");
    // MockBackend returns empty vec — count should be 0, clamped by min(0, 5) = 0.
    assert_eq!(found_count, 0, "expected 0 objects from MockBackend");

    // Call with max_count=0 — should also succeed and return 0.
    let mut zero_objects = [CK_INVALID_HANDLE; 1];
    let mut zero_count: CK_ULONG = 99;
    let zero_rv = unsafe {
        dispatch::general::c_find_objects(
            shim.session,
            zero_objects.as_mut_ptr(),
            0,
            &mut zero_count,
        )
    };
    assert_eq!(zero_rv, CKR_OK as CK_RV, "C_FindObjects(max=0)");
    assert_eq!(zero_count, 0, "max_count=0 should return 0 objects");

    let final_rv = unsafe { dispatch::general::c_find_objects_final(shim.session) };
    assert_eq!(final_rv, CKR_OK as CK_RV, "C_FindObjectsFinal");

    drop(shim);
}

#[test]
fn generate_random_returns_exact_requested_length() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    // Request 16 bytes of random data.
    let mut buf = [0_u8; 16];
    let rv = unsafe {
        dispatch::general::c_generate_random(shim.session, buf.as_mut_ptr(), buf.len() as CK_ULONG)
    };
    assert_eq!(rv, CKR_OK as CK_RV, "C_GenerateRandom(16)");
    // MockBackend fills with 0x42.
    assert_eq!(buf, [0x42_u8; 16], "random data should be 0x42 (mock pattern)");

    // Request 1 byte.
    let mut one = [0_u8; 1];
    let rv2 = unsafe { dispatch::general::c_generate_random(shim.session, one.as_mut_ptr(), 1) };
    assert_eq!(rv2, CKR_OK as CK_RV, "C_GenerateRandom(1)");
    assert_eq!(one[0], 0x42, "single random byte should be 0x42");

    // Request 0 bytes — valid per spec (no-op).
    let mut empty = [0_u8; 0];
    let rv3 = unsafe { dispatch::general::c_generate_random(shim.session, empty.as_mut_ptr(), 0) };
    assert_eq!(rv3, CKR_OK as CK_RV, "C_GenerateRandom(0)");

    drop(shim);
}

#[test]
fn generate_random_wrong_length_daemon_response_returns_general_error() {
    // W1-L3-08: a daemon response whose length differs from the requested
    // length is a protocol violation, not a backend failure: it must map to
    // CKR_GENERAL_ERROR, never the CKR_DEVICE_ERROR catch-all. Recorded
    // pre-fix state: both short and long responses returned DEVICE_ERROR.
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    // Short response: 4 bytes for a 16-byte request.
    daemon.backend.set_next_random_bytes(vec![0x42; 4]);
    let mut buf = [0xA5_u8; 16];
    let rv = unsafe {
        dispatch::general::c_generate_random(shim.session, buf.as_mut_ptr(), buf.len() as CK_ULONG)
    };
    assert_eq!(rv, CKR_GENERAL_ERROR as CK_RV, "short daemon response");
    assert_eq!(buf, [0xA5; 16], "short response must not write output");

    // Long response: 20 bytes for a 16-byte request.
    daemon.backend.set_next_random_bytes(vec![0x42; 20]);
    let rv = unsafe {
        dispatch::general::c_generate_random(shim.session, buf.as_mut_ptr(), buf.len() as CK_ULONG)
    };
    assert_eq!(rv, CKR_GENERAL_ERROR as CK_RV, "long daemon response");
    assert_eq!(buf, [0xA5; 16], "long response must not write output");

    drop(shim);
}

/// Issue #92: the value goes into the output buffer of the call that answered
/// `CKR_PENDING`. What the caller left in `CK_ASYNC_DATA` is not read, as by a
/// provider. The mock backend returns 8 bytes of 0xA5 for any function name.
#[test]
fn shim_async_complete_writes_to_the_buffer_of_the_original_call() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let complete = |async_data: &mut CK_ASYNC_DATA| unsafe {
        dispatch::general::c_async_complete(
            shim.session,
            c"C_Encrypt".as_ptr() as *mut CK_UTF8CHAR,
            async_data,
        )
    };
    let mut unrelated = [0xAA_u8; 8];
    let fresh = |p_value| CK_ASYNC_DATA {
        ulVersion: 77,
        pValue: p_value,
        ulValue: 8,
        hObject: 5,
        hAdditionalObject: 6,
    };

    let mut original = [0xEE_u8; 9];
    let buffer = original.as_mut_ptr();
    state::remember_async_output(shim.session, "C_Encrypt", buffer, 9);
    let mut async_data = fresh(unrelated.as_mut_ptr());
    assert_eq!(complete(&mut async_data), CKR_OK as CK_RV);
    // By-value copies: CK_ASYNC_DATA is packed on Windows MSVC.
    let (version, p_value, length) = (async_data.ulVersion, async_data.pValue, async_data.ulValue);
    assert_eq!((version, p_value, length), (1, buffer, 8));
    let (object, additional) = (async_data.hObject, async_data.hAdditionalObject);
    assert_eq!((object, additional), (0, 0));
    assert_eq!(original, [0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xEE]);
    assert_eq!(unrelated, [0xAA; 8]);

    // A value for which there is no buffer, or that does not fit, is not
    // written anywhere. The buffer above is used up.
    original = [0xEE; 9];
    let mut async_data = fresh(unrelated.as_mut_ptr());
    assert_eq!(complete(&mut async_data), CKR_DEVICE_ERROR as CK_RV);
    state::remember_async_output(shim.session, "C_Encrypt", original.as_mut_ptr(), 7);
    assert_eq!(complete(&mut async_data), CKR_DEVICE_ERROR as CK_RV);
    let (version, p_value) = (async_data.ulVersion, async_data.pValue);
    assert_eq!((version, p_value), (77, unrelated.as_mut_ptr()));
    assert_eq!((original, unrelated), ([0xEE; 9], [0xAA; 8]));

    // A closed session forgets its buffers.
    let session = shim.session;
    state::remember_async_output(session, "C_Encrypt", original.as_mut_ptr(), 9);
    drop(shim);
    assert!(state::take_async_output(session, "C_Encrypt").is_none());
}

#[test]
fn shim_async_complete_overlong_function_name_returns_arguments_bad() {
    // W1-C6-06: the function-name scan is bounded (256 bytes); a name with
    // no NUL inside the bound is a loud ARGUMENTS_BAD, never an unbounded
    // read. The NUL at byte 300 keeps this in-bounds either way.
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    let shim = ShimSession::new();

    let mut buf = [0xAA_u8; 8];
    let mut async_data = CK_ASYNC_DATA {
        ulVersion: 0,
        pValue: buf.as_mut_ptr(),
        ulValue: buf.len() as CK_ULONG,
        hObject: CK_INVALID_HANDLE,
        hAdditionalObject: CK_INVALID_HANDLE,
    };
    let mut name = vec![b'A'; 300];
    name.push(0);
    let rv = unsafe {
        dispatch::general::c_async_complete(
            shim.session,
            name.as_ptr() as *mut CK_UTF8CHAR,
            &mut async_data,
        )
    };
    assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV, "C_AsyncComplete(overlong name)");

    drop(shim);
}

/// W1-L6-29: a mid-session reconnect preserves the logical context — the
/// fresh channel serves the SAME server-side context, so the session's
/// finalize still removes it (no orphan). Without preservation the swap
/// dropped the id, later calls (including finalize) short-circuited
/// locally on the empty id, and the server context leaked.
#[test]
fn steady_state_reconnect_preserves_client_context() {
    let _guard = shim_state_test_guard();
    let daemon = TestDaemon::shared();
    let shim = ShimSession::new();
    let live_contexts = || daemon.block_on(async { daemon.context_manager.context_ids().len() });
    assert_eq!(live_contexts(), 1, "setup: one live context for this session");
    let ctx_before =
        state::runtime().block_on(async { state::client().lock().await.context_id_opt() });
    assert!(ctx_before.is_some(), "setup: client holds a context id");

    // Force the steady-state reconnect path on the next data-plane call.
    state::mark_client_reconnect_required();
    let mut slot_count: CK_ULONG = 0;
    let rv = unsafe {
        dispatch::general::c_get_slot_list(CK_FALSE, std::ptr::null_mut(), &mut slot_count)
    };
    assert_eq!(rv, CKR_OK as CK_RV, "data call across the reconnect must succeed");

    // The id survived the swap and no extra context was minted.
    let ctx_after =
        state::runtime().block_on(async { state::client().lock().await.context_id_opt() });
    assert_eq!(ctx_after, ctx_before, "reconnect must preserve the context id");
    assert_eq!(live_contexts(), 1, "reconnect must mint no extra context");

    // …and the session's finalize removes that one context (no orphan).
    drop(shim);
    assert_eq!(live_contexts(), 0, "finalize after reconnect must remove the context");
}

/// W1-L11-11 pin: the initialize/finalize context-id lifecycle on the
/// shared client. `c_initialize` must store the id (later data-plane
/// calls clone it) and `c_finalize` must clear it (no released context
/// retained). Must hold identically before AND after the
/// clone-before-RPC migration — a naive clone without propagation would
/// leave the shared id empty after init (breaking every later call) or
/// stale after finalize.
#[test]
fn initialize_finalize_context_id_lifecycle() {
    let _guard = shim_state_test_guard();
    let _daemon = TestDaemon::shared();
    {
        let _shim = ShimSession::new();
        let ctx =
            state::runtime().block_on(async { state::client().lock().await.context_id_opt() });
        assert!(ctx.is_some(), "c_initialize must store the context id on the shared client");
    }
    // ShimSession::drop ran c_finalize: the shared client's id is cleared.
    let ctx = state::runtime().block_on(async { state::client().lock().await.context_id_opt() });
    assert!(ctx.is_none(), "c_finalize must clear the context id on the shared client");
}

// ---------------------------------------------------------------------------
// R5/F1: CBC message-parameter encode audit + v1-opaque emission.
// ---------------------------------------------------------------------------

/// NIST SP 800-38A F.2.1 AES-CBC-128 vectors (mirrors T1's backend oracle at
/// the shim layer): the IV rides the message Init, block 1 drives the
/// one-shot leg, block 2 drives the multipart Next leg.
const R5_NIST_CBC_IV: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const R5_NIST_CBC_PT1: [u8; 16] = [
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
];
const R5_NIST_CBC_PT2: [u8; 16] = [
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
];

/// R5/F1 audit (C-shim edge): a CBC message init carrying a materialized
/// 16-byte IV fails closed locally with `MECHANISM_PARAM_INVALID` — the
/// Unmodeled arm never reads the bytes and no RPC reaches the daemon.
/// R23: legacy capability is simulated (the shared `TestDaemon` now probes
/// to v1) — the legacy-identity pin stays byte-exact against an old daemon.
#[test]
fn audit_cbc_message_init_with_iv_fails_closed_locally() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let _legacy = R23LegacyGuard::simulate_old_daemon();
    let key = create_object(shim.session);
    let daemon = TestDaemon::shared();
    let calls_before = daemon.backend.message_init_contract_call_count();

    let mut iv = R5_NIST_CBC_IV;
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    let rv =
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) };
    assert_eq!(rv, CKR_MECHANISM_PARAM_INVALID as CK_RV);
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        None,
        "failed init installs no shape",
    );
    assert_eq!(
        daemon.backend.message_init_contract_call_count(),
        calls_before,
        "local fail-closed emits no RPC",
    );
}

/// Panic-safe save/restore for the endpoint env var (mirrors the
/// `SavedEndpointEnv` pattern in `endpoint.rs`): R5 tests point the shim
/// at an owned CBC daemon and must not leak its dropped endpoint.
struct R5SavedEndpoint {
    endpoint: Option<String>,
}

impl R5SavedEndpoint {
    fn capture() -> Self {
        Self { endpoint: std::env::var("PKCS11_PROXY_ENDPOINT").ok() }
    }
}

impl Drop for R5SavedEndpoint {
    fn drop(&mut self) {
        unsafe {
            match &self.endpoint {
                Some(v) => std::env::set_var("PKCS11_PROXY_ENDPOINT", v),
                None => std::env::remove_var("PKCS11_PROXY_ENDPOINT"),
            }
        }
    }
}

/// R5/F1 drop-mechanics probe (test-only, mechanics-only): forces
/// transport capability 1 in scope on BOTH edges (the shim snapshot
/// and the shared-client cache — production feeds both from the same
/// discovery probe) and forces legacy 0 on drop. It does NOT
/// save/restore the probed value: since the R23 advertisement a fresh
/// `ShimSession` probes to 1, so the forced 0 is a deliberate legacy
/// simulation, not a restore (the restore test pins the forced-legacy
/// outcome). The test must hold `shim_state_test_guard`; a fresh
/// `ShimSession` re-probes (to 1) anyway, so a leak could only affect
/// the current test.
struct R5TransportMechanicsGuard;

impl R5TransportMechanicsGuard {
    fn inject() -> Self {
        crate::interface_probe::set_mechanism_parameter_transport_version_for_tests(1);
        state::runtime().block_on(async {
            state::client().lock().await.set_mechanism_parameter_transport_version_for_tests(1);
        });
        assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 1);
        Self
    }
}

impl Drop for R5TransportMechanicsGuard {
    fn drop(&mut self) {
        crate::interface_probe::set_mechanism_parameter_transport_version_for_tests(0);
        state::runtime().block_on(async {
            state::client().lock().await.set_mechanism_parameter_transport_version_for_tests(0);
        });
    }
}

/// R23: simulates a PRE-v1 daemon on BOTH edges (the shim snapshot and the
/// shared-client cache) by injecting legacy 0 after the real probe, and
/// restores the probed production value 1 on drop. Legacy-behavior tests
/// use this: since the R23 advertisement every real `TestDaemon` probes
/// to 1, so legacy capability is only reachable by simulating an old
/// daemon's absent advertisement. The test must hold
/// `shim_state_test_guard`.
struct R23LegacyGuard;

impl R23LegacyGuard {
    fn simulate_old_daemon() -> Self {
        crate::interface_probe::set_mechanism_parameter_transport_version_for_tests(0);
        state::runtime().block_on(async {
            state::client().lock().await.set_mechanism_parameter_transport_version_for_tests(0);
        });
        assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 0);
        Self
    }
}

impl Drop for R23LegacyGuard {
    fn drop(&mut self) {
        crate::interface_probe::set_mechanism_parameter_transport_version_for_tests(1);
        state::runtime().block_on(async {
            state::client().lock().await.set_mechanism_parameter_transport_version_for_tests(1);
        });
    }
}

/// R23 production-path v1-on-capability: a plain `ShimSession` probe
/// against a production `TestDaemon` (no injection, no override) records
/// transport capability 1 — the advertisement the daemon ships since the
/// R23 flip. The R5 one-shot/multipart legs below prove the client edge
/// encodes v1 from the same probe end-to-end.
#[test]
fn production_probe_records_v1_no_override() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = cbc_daemon();
    let _shim = ShimSession::with_endpoint(&daemon.endpoint);
    assert_eq!(
        crate::interface_probe::mechanism_parameter_transport_version(),
        1,
        "production discovery must advertise v1 (R23 flip, no override)"
    );
}

fn cbc_daemon() -> TestDaemon {
    TestDaemon::fresh_with_mechanisms(vec![
        CkMechanismType::SHA256,
        CkMechanismType::RSA_PKCS,
        CkMechanismType::AES_ECB,
        CkMechanismType::AES_GCM,
        CkMechanismType::AES_CBC,
        CkMechanismType::AES_KEY_GEN,
    ])
}

fn assert_raw_iv(
    recorded: Option<pkcs11_proxy_ng_proto::convert::message_params::MessageParameter>,
    label: &str,
) {
    match recorded {
        Some(pkcs11_proxy_ng_proto::convert::message_params::MessageParameter::Raw(bytes)) => {
            bytes.expose(|raw| assert_eq!(raw, R5_NIST_CBC_IV.as_slice(), "{label}"));
        }
        other => panic!("{label} must record the exact IV bytes, got {other:?}"),
    }
}

/// R5/F1 one-shot leg: a CBC message Init carrying the 16-byte NIST IV
/// succeeds through v1, and the one-shot `C_EncryptMessage` with the same
/// IV returns the mock's exact bytes. Both legs record the exact IV at the
/// strict mock.
/// R23 (F1-live proof): the capability arrives via PRODUCTION discovery
/// (no injection, no override) — the real probe records 1 on both edges.
#[test]
fn cbc_encrypt_message_one_shot_v1_exact_bytes() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = cbc_daemon();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    // R23: the production daemon advertises v1 — the real probe path
    // records 1 (RED pre-flip: the hard-0 daemon advertised nothing).
    assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 1);

    let key = create_object(shim.session);
    let mut iv = R5_NIST_CBC_IV;
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "v1 CBC init succeeds",
    );
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Unmodeled),
    );
    let (init_param, _) =
        daemon.backend.last_message_init_contract().expect("mock records the init contract");
    assert_raw_iv(Some(init_param), "v1 init");

    let mut output = [0u8; 16];
    let mut output_len = output.len() as CK_ULONG;
    let rv = unsafe {
        dispatch::general::c_encrypt_message(
            shim.session,
            iv.as_mut_ptr().cast(),
            iv.len() as CK_ULONG,
            std::ptr::null_mut(),
            0,
            R5_NIST_CBC_PT1.as_ptr() as CK_BYTE_PTR,
            R5_NIST_CBC_PT1.len() as CK_ULONG,
            output.as_mut_ptr(),
            &mut output_len,
        )
    };
    assert_eq!(rv, CKR_OK as CK_RV, "v1 CBC one-shot succeeds");
    assert_eq!(output_len as usize, R5_NIST_CBC_PT1.len());
    let expected: Vec<u8> = R5_NIST_CBC_PT1.iter().map(|byte| byte ^ 0x42).collect();
    assert_eq!(output.as_slice(), expected.as_slice(), "mock xor_bytes output");
    assert_raw_iv(daemon.backend.last_message_parameter_call(), "v1 one-shot");
    assert_eq!(
        test_message_shape(shim.session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Unmodeled),
        "success preserves the shape",
    );
}

/// R5/F1 multipart leg: the CBC Init rides v1 (exact IV bytes at the
/// mock), then a `Begin`/`Next` sequence carries the IV through the
/// multipart contract with exact bytes and mock-exact output.
/// R23 (F1-live proof): production discovery feeds v1 (no injection).
#[test]
fn cbc_multipart_init_begin_next_v1_exact_bytes() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = cbc_daemon();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    // R23 (F1-live proof): production discovery feeds v1 (no injection).
    assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 1);

    let key = create_object(shim.session);
    let mut iv = R5_NIST_CBC_IV;
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "v1 CBC multipart init succeeds",
    );
    let (init_param, _) =
        daemon.backend.last_message_init_contract().expect("mock records the init contract");
    assert_raw_iv(Some(init_param), "v1 multipart init");

    assert_eq!(
        unsafe {
            dispatch::general::c_encrypt_message_begin(
                shim.session,
                iv.as_mut_ptr().cast(),
                iv.len() as CK_ULONG,
                std::ptr::null_mut(),
                0,
            )
        },
        CKR_OK as CK_RV,
        "v1 CBC Begin succeeds",
    );
    assert_raw_iv(daemon.backend.last_message_parameter_call(), "v1 Begin");

    let mut part_out = [0u8; 16];
    let mut part_len = part_out.len() as CK_ULONG;
    let rv = unsafe {
        dispatch::general::c_encrypt_message_next(
            shim.session,
            iv.as_mut_ptr().cast(),
            iv.len() as CK_ULONG,
            R5_NIST_CBC_PT2.as_ptr() as CK_BYTE_PTR,
            R5_NIST_CBC_PT2.len() as CK_ULONG,
            part_out.as_mut_ptr(),
            &mut part_len,
            CKF_END_OF_MESSAGE,
        )
    };
    assert_eq!(rv, CKR_OK as CK_RV, "v1 CBC Next succeeds");
    assert_eq!(part_len as usize, R5_NIST_CBC_PT2.len());
    let expected: Vec<u8> = R5_NIST_CBC_PT2.iter().map(|byte| byte ^ 0x42).collect();
    assert_eq!(part_out.as_slice(), expected.as_slice(), "mock xor_bytes part output");
    assert_raw_iv(daemon.backend.last_message_parameter_call(), "v1 Next");
}

/// R5/F1 legacy-identity: dropping the injection restores byte-identical
/// legacy behavior — the CBC init fails closed locally again.
#[test]
fn transport_restore_returns_legacy_fail_closed() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let key = create_object(shim.session);
    {
        let _v1 = R5TransportMechanicsGuard::inject();
        assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 1);
    }
    assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 0);
    let mut iv = R5_NIST_CBC_IV;
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_MECHANISM_PARAM_INVALID as CK_RV,
        "restored capability fails closed exactly as before",
    );
}

fn gcm_daemon() -> TestDaemon {
    TestDaemon::fresh_with_mechanisms(vec![
        CkMechanismType::SHA256,
        CkMechanismType::AES_ECB,
        CkMechanismType::AES_GCM,
        CkMechanismType::AES_KEY_GEN,
    ])
}

/// R17 mixed-field fix, end to end: a classic `C_EncryptInit` carrying
/// valid-IV + NULL-AAD-16 GCM params succeeds under v1 (shim typed read →
/// client v1 encode → daemon v1 decode → strict-mock accept). Pre-R17 the
/// IV is discarded into legacy `Raw` and the init fails closed locally
/// with `PARAM_INVALID`.
/// R23: the capability arrives via PRODUCTION discovery (no injection) —
/// the production-path classic-v1 proof. RED pre-flip (probe records 0).
#[test]
fn gcm_mixed_iv_aad_null_16_encrypt_init_v1_succeeds() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = gcm_daemon();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 1);

    let key = create_object(shim.session);
    let mut iv = [0x11u8; 12];
    let gcm = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: 96,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 16,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: &gcm as *const _ as CK_VOID_PTR,
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "v1 mixed GCM init succeeds end-to-end",
    );
}

/// R17 legacy control: the same mixed call against a simulated old
/// daemon (legacy 0 — the real probe yields v1 since R23) fails closed
/// locally with `PARAM_INVALID`, byte-identical to pre-R17 (legacy
/// capability preserves existing behavior exactly).
#[test]
fn gcm_mixed_iv_aad_null_16_legacy_stays_fail_closed() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = gcm_daemon();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    assert_eq!(crate::interface_probe::mechanism_parameter_transport_version(), 1);
    let _legacy = R23LegacyGuard::simulate_old_daemon();

    let key = create_object(shim.session);
    let mut iv = [0x11u8; 12];
    let gcm = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: 96,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 16,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: &gcm as *const _ as CK_VOID_PTR,
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_encrypt_init(shim.session, &mut mechanism, key) },
        CKR_MECHANISM_PARAM_INVALID as CK_RV,
        "legacy mixed GCM init still fails closed locally",
    );
}

// Q01-P2: after a partial close-all (aggregate transient failure), a
// dead-but-retained member must answer SESSION_HANDLE_INVALID for an
// invalid mechanism (native precedence: session resolution before
// mechanism validation), while the surviving member keeps the local
// mechanism error and stays usable.
#[test]
fn correctness_close_all_partial_failure_dead_member_precedence() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let first = shim.session;
    let second = shim.open_additional_session();
    let key = create_object(first);
    let daemon = TestDaemon::shared();

    // One-shot: the first close in the batch fails transiently while the
    // other succeeds — aggregate FUNCTION_FAILED with one dead member.
    daemon.backend.set_next_message_lifecycle_action(MockMessageLifecycleAction::Return(
        CkRv::FUNCTION_FAILED,
    ));
    let close_rv = unsafe { dispatch::general::c_close_all_sessions(shim.slot_id) };
    assert_eq!(close_rv, CKR_FUNCTION_FAILED as CK_RV);

    // Identify the dead member authoritatively (batch order is dynamic).
    let mut info = std::mem::MaybeUninit::<CK_SESSION_INFO>::uninit();
    let first_rv = unsafe { dispatch::general::c_get_session_info(first, info.as_mut_ptr()) };
    let mut info2 = std::mem::MaybeUninit::<CK_SESSION_INFO>::uninit();
    let second_rv = unsafe { dispatch::general::c_get_session_info(second, info2.as_mut_ptr()) };
    assert_ne!(first_rv, second_rv, "a partial batch must leave exactly one member dead");
    let (dead, survivor) =
        if first_rv == CKR_OK as CK_RV { (second, first) } else { (first, second) };

    // Locally-invalid GCM params (truncated struct image): mechanism
    // parse fails in the shim with PARAM_INVALID, before any key/handle
    // use or daemon round-trip.
    let mut iv = [0xAA_u8; 12];
    let gcm = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: 96,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: &gcm as *const _ as CK_VOID_PTR,
        ulParameterLen: 1,
    };
    assert_eq!(
        unsafe { dispatch::general::c_encrypt_init(dead, &mut mechanism, key) },
        CKR_SESSION_HANDLE_INVALID as CK_RV,
        "a dead-but-retained member must resolve the session before the mechanism"
    );
    assert_eq!(
        unsafe { dispatch::general::c_encrypt_init(survivor, &mut mechanism, key) },
        CKR_MECHANISM_PARAM_INVALID as CK_RV,
        "the survivor keeps local mechanism validation"
    );

    // The survivor stays usable; the dead member stays reconciled.
    let mut good = sha256_mechanism();
    assert_eq!(
        unsafe { dispatch::general::c_digest_init(survivor, &mut good) },
        CKR_OK as CK_RV,
        "the surviving member must stay usable after a partial batch"
    );
    let mut good2 = sha256_mechanism();
    assert_eq!(
        unsafe { dispatch::general::c_digest_init(dead, &mut good2) },
        CKR_SESSION_HANDLE_INVALID as CK_RV,
        "the reconciled dead member must keep reporting invalid"
    );
}

// Q01-P2 message-continuation pin: a partial close-all must preserve the
// survivor's message-operation discriminators (the in-flight op
// continues), while the dead member's state reconciles away once
// observed dead.
#[test]
fn correctness_close_all_partial_failure_preserves_survivor_discriminators() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let first = shim.session;
    let second = shim.open_additional_session();
    let daemon = TestDaemon::shared();

    // An in-flight GCM message op on BOTH members (shape recorded).
    for session in [first, second] {
        let key = create_object(session);
        let mut iv = [0x11_u8; 12];
        let mut tag = [0_u8; 16];
        let mut parameter = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: iv.len() as CK_ULONG,
            ulIvFixedBits: 96,
            ivGenerator: CKG_NO_GENERATE,
            pTag: tag.as_mut_ptr(),
            ulTagBits: 128,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
            ulParameterLen: std::mem::size_of_val(&parameter) as CK_ULONG,
        };
        assert_eq!(
            unsafe { dispatch::general::c_message_encrypt_init(session, &mut mechanism, key) },
            CKR_OK as CK_RV,
        );
        assert_eq!(
            test_message_shape(session, state::MessageOperation::Encrypt),
            Some(MessageParameterShape::Gcm),
            "setup: the message shape must be recorded"
        );
    }

    daemon.backend.set_next_message_lifecycle_action(MockMessageLifecycleAction::Return(
        CkRv::FUNCTION_FAILED,
    ));
    let close_rv = unsafe { dispatch::general::c_close_all_sessions(shim.slot_id) };
    assert_eq!(close_rv, CKR_FUNCTION_FAILED as CK_RV);

    let mut info = std::mem::MaybeUninit::<CK_SESSION_INFO>::uninit();
    let first_rv = unsafe { dispatch::general::c_get_session_info(first, info.as_mut_ptr()) };
    let mut info2 = std::mem::MaybeUninit::<CK_SESSION_INFO>::uninit();
    let second_rv = unsafe { dispatch::general::c_get_session_info(second, info2.as_mut_ptr()) };
    assert_ne!(first_rv, second_rv, "a partial batch must leave exactly one member dead");
    let (dead, survivor) =
        if first_rv == CKR_OK as CK_RV { (second, first) } else { (first, second) };

    // The survivor's discriminator survives the retained batch, so the
    // in-flight op continues end to end.
    assert_eq!(
        test_message_shape(survivor, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a partial batch must preserve the survivor's discriminators"
    );
    let data_before = daemon.backend.data_op_call_count();
    let mut iv = [0x11_u8; 12];
    let mut tag = [0_u8; 16];
    let mut parameter = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 96,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: 128,
    };
    let input = [0x22_u8; 8];
    let mut output = [0u8; 32];
    let mut output_len = output.len() as CK_ULONG;
    let cont_rv = unsafe {
        dispatch::general::c_encrypt_message(
            survivor,
            (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
            std::mem::size_of_val(&parameter) as CK_ULONG,
            std::ptr::null_mut(),
            0,
            input.as_ptr() as CK_BYTE_PTR,
            input.len() as CK_ULONG,
            output.as_mut_ptr(),
            &mut output_len,
        )
    };
    assert_eq!(cont_rv, CKR_OK as CK_RV, "the survivor's in-flight op must continue");
    assert!(
        daemon.backend.data_op_call_count() > data_before,
        "the continuation must reach the backend, not fail locally"
    );

    // The dead member reconciles away once observed dead: an invalid
    // mechanism now reports the session error and drops its state.
    let mut bad_iv = [0xAA_u8; 12];
    let bad_gcm = CK_GCM_PARAMS {
        pIv: bad_iv.as_mut_ptr(),
        ulIvLen: bad_iv.len() as CK_ULONG,
        ulIvBits: 96,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    let mut bad_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: &bad_gcm as *const _ as CK_VOID_PTR,
        ulParameterLen: 1,
    };
    assert_eq!(
        unsafe { dispatch::general::c_encrypt_init(dead, &mut bad_mechanism, CK_INVALID_HANDLE) },
        CKR_SESSION_HANDLE_INVALID as CK_RV,
        "a dead-but-retained member must resolve the session before the mechanism"
    );
    assert_eq!(
        test_message_shape(dead, state::MessageOperation::Encrypt),
        None,
        "the reconciled dead member drops its discriminators"
    );
}

// Q01 round 4 (M1): a client-deadline singular close (DeadlineExceeded ->
// FUNCTION_FAILED/Transport) retains + suspects instead of evicting;
// the detached server close settles OK late and removes the mapping,
// so an invalid Init then reports SHI (probe-confirmed death) with
// member-only eviction — never the mechanism error, never a SHI for a
// live handle.
#[test]
fn timed_out_singular_close_retains_until_late_settlement_then_reports_handle_invalid() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    set_test_message_shape(session, state::MessageOperation::Encrypt, MessageParameterShape::Gcm);

    let daemon = TestDaemon::shared();
    daemon.backend.set_close_session_delay(Duration::from_millis(800));
    set_shim_rpc_timeout(Duration::from_millis(200));
    let rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_session_delay();
    set_shim_rpc_timeout(DEFAULT_RPC_TIMEOUT);

    assert_eq!(
        rv, CKR_FUNCTION_FAILED as CK_RV,
        "a deadline close must answer transport FUNCTION_FAILED"
    );
    assert!(state::is_session_known(session), "a deadline close must retain the handle");
    assert!(state::is_session_suspect(session), "a deadline close must mark the handle suspect");
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a deadline close must preserve authoritative shape state",
    );

    // Late settlement: the detached close completes OK and removes the
    // server mapping (polled, not slept).
    let settled_rv =
        poll_session_info_rv(session, CKR_SESSION_HANDLE_INVALID as CK_RV, Duration::from_secs(10));
    assert_eq!(
        settled_rv, CKR_SESSION_HANDLE_INVALID as CK_RV,
        "the late OK settlement must remove the server mapping"
    );

    // Invalid Init on the late-dead member: the session error wins.
    assert_eq!(
        invalid_encrypt_init_rv(session),
        CKR_SESSION_HANDLE_INVALID as CK_RV,
        "a late-dead member must resolve the session before the mechanism"
    );
    assert!(!state::is_session_known(session), "the confirmed-dead member must evict");
    assert!(
        !state::is_session_suspect(session),
        "the confirmed-dead member must clear suspicion with the eviction"
    );
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        None,
        "the confirmed-dead member must drop its discriminators"
    );
}

// Q01 round 4 (M1): the alive twin — a deadline close whose late
// completion settles transiently reactivates the member, and the next
// valid Init reconciles it (success clears suspicion, the op runs).
#[test]
fn timed_out_singular_close_reconciles_alive_member_after_transient_settlement() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    set_test_message_shape(session, state::MessageOperation::Encrypt, MessageParameterShape::Gcm);

    let daemon = TestDaemon::shared();
    daemon.backend.set_close_session_delay(Duration::from_millis(800));
    daemon.backend.inject_close_error(CkRv::FUNCTION_FAILED);
    set_shim_rpc_timeout(Duration::from_millis(200));
    let rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_session_delay();
    set_shim_rpc_timeout(DEFAULT_RPC_TIMEOUT);
    // The injected error stays armed: the late completion must observe
    // the transient failure (cleared right after the poll below).

    assert_eq!(
        rv, CKR_FUNCTION_FAILED as CK_RV,
        "a deadline close must answer transport FUNCTION_FAILED"
    );
    assert!(state::is_session_known(session), "a deadline close must retain the handle");
    assert!(state::is_session_suspect(session), "a deadline close must mark the handle suspect");

    // Late transient settlement reactivates the mapping (polled, then
    // the injection clears before any assert can leak it).
    let alive_rv = poll_session_info_rv(session, CKR_OK as CK_RV, Duration::from_secs(10));
    daemon.backend.clear_close_error();
    assert_eq!(
        alive_rv, CKR_OK as CK_RV,
        "the late transient settlement must reactivate the member"
    );

    // A valid Init reconciles the survivor: the op runs and suspicion
    // clears without touching the survivor's discriminators.
    let mut mechanism = sha256_mechanism();
    let digest_rv = unsafe { dispatch::general::c_digest_init(session, &mut mechanism) };
    assert_eq!(
        digest_rv, CKR_OK as CK_RV,
        "a reactivated member must admit a valid Init after a deadline close"
    );
    assert!(!state::is_session_suspect(session), "an alive daemon verdict must clear suspicion");
    assert!(state::is_session_known(session), "an alive verdict must keep the handle");

    // Cleanup closes terminally now that the late completion landed.
    assert_eq!(
        unsafe { dispatch::general::c_close_session(session) },
        CKR_OK as CK_RV,
        "a retry after transient settlement must close"
    );
}

// Q01 round 4 (M1): the batch path — a deadline close-all
// (DeadlineExceeded -> FUNCTION_FAILED/Transport, slot-scoped) retains
// + suspects every member instead of evicting; each late OK settlement
// then reconciles its member to SHI on next use.
#[test]
fn timed_out_close_all_retains_members_until_late_settlement() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let first = shim.session;
    let second = shim.open_additional_session();
    for session in [first, second] {
        set_test_message_shape(
            session,
            state::MessageOperation::Encrypt,
            MessageParameterShape::Gcm,
        );
    }

    let daemon = TestDaemon::shared();
    daemon.backend.set_close_session_delay(Duration::from_millis(800));
    set_shim_rpc_timeout(Duration::from_millis(200));
    let rv = unsafe { dispatch::general::c_close_all_sessions(shim.slot_id) };
    daemon.backend.clear_close_session_delay();
    set_shim_rpc_timeout(DEFAULT_RPC_TIMEOUT);

    assert_eq!(
        rv, CKR_FUNCTION_FAILED as CK_RV,
        "a deadline close-all must answer transport FUNCTION_FAILED"
    );
    for session in [first, second] {
        assert!(
            state::is_session_known(session),
            "a deadline close-all must retain member {session}"
        );
        assert!(
            state::is_session_suspect(session),
            "a deadline close-all must mark member {session} suspect"
        );
        assert_eq!(
            test_message_shape(session, state::MessageOperation::Encrypt),
            Some(MessageParameterShape::Gcm),
            "a deadline close-all must preserve member {session}'s shape",
        );
    }

    // Each late OK settlement removes its mapping; each member then
    // reconciles to SHI on an invalid Init with member-only eviction.
    for session in [first, second] {
        let settled_rv = poll_session_info_rv(
            session,
            CKR_SESSION_HANDLE_INVALID as CK_RV,
            Duration::from_secs(10),
        );
        assert_eq!(
            settled_rv, CKR_SESSION_HANDLE_INVALID as CK_RV,
            "the late OK settlement must remove member {session}'s mapping"
        );
        assert_eq!(
            invalid_encrypt_init_rv(session),
            CKR_SESSION_HANDLE_INVALID as CK_RV,
            "late-dead member {session} must resolve the session before the mechanism"
        );
        assert!(!state::is_session_known(session), "confirmed-dead member {session} must evict");
    }
}

// Q01 round 5 (m1): the exact late-settlement sequence — a retained
// singular decoded FUNCTION_FAILED marks the handle suspect (batch
// parity); a retry close under a client deadline then answers transport
// FUNCTION_FAILED and retains, and its late OK settlement removes the
// server mapping, so an invalid Init reports SHI (native error precedence
// via the suspect probe with member-only eviction), while a live member
// keeps the mechanism error with no probe eviction. No manual
// native-handle kill: the mapping removal is a real detached settlement.
#[test]
fn singular_decoded_failure_marks_suspect_and_late_death_reports_handle_invalid() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    let control = shim.open_additional_session();
    set_test_message_shape(session, state::MessageOperation::Encrypt, MessageParameterShape::Gcm);

    let daemon = TestDaemon::shared();
    // Baseline: the invalid Init shape answers the mechanism error (not
    // SHI, not OK) on a healthy member.
    let baseline_mech_rv = invalid_encrypt_init_rv(control);
    assert_ne!(
        baseline_mech_rv, CKR_SESSION_HANDLE_INVALID as CK_RV,
        "setup: the invalid Init must fail on the mechanism, not the session"
    );
    assert_ne!(baseline_mech_rv, CKR_OK as CK_RV, "setup: the invalid Init must fail");

    daemon.backend.inject_close_error(CkRv::FUNCTION_FAILED);
    let rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_error();

    assert_eq!(rv, CKR_FUNCTION_FAILED as CK_RV);
    assert!(state::is_session_known(session), "a decoded failure must retain the handle");
    assert!(
        state::is_session_suspect(session),
        "a retained singular outcome must mark the handle suspect"
    );
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a decoded failure must preserve authoritative shape state",
    );

    // Late death by real settlement: a retry close under a client
    // deadline (DeadlineExceeded -> FUNCTION_FAILED/Transport) retains +
    // suspects instead of evicting; the detached server close settles OK
    // late and removes the server mapping.
    daemon.backend.set_close_session_delay(Duration::from_millis(800));
    set_shim_rpc_timeout(Duration::from_millis(200));
    let retry_rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_session_delay();
    set_shim_rpc_timeout(DEFAULT_RPC_TIMEOUT);

    assert_eq!(
        retry_rv, CKR_FUNCTION_FAILED as CK_RV,
        "a deadline close must answer transport FUNCTION_FAILED"
    );
    assert!(state::is_session_known(session), "a deadline close must retain the handle");
    assert!(state::is_session_suspect(session), "a deadline close must mark the handle suspect");
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a deadline close must preserve authoritative shape state",
    );

    let settled_rv =
        poll_session_info_rv(session, CKR_SESSION_HANDLE_INVALID as CK_RV, Duration::from_secs(10));
    assert_eq!(
        settled_rv, CKR_SESSION_HANDLE_INVALID as CK_RV,
        "the late OK settlement must remove the server mapping"
    );

    // Invalid Init on the late-dead member: the session error wins and
    // the member reconciles away (member-only eviction).
    assert_eq!(
        invalid_encrypt_init_rv(session),
        CKR_SESSION_HANDLE_INVALID as CK_RV,
        "a late-dead member must resolve the session before the mechanism"
    );
    assert!(!state::is_session_known(session), "the confirmed-dead member must evict");
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        None,
        "the confirmed-dead member must drop its discriminators"
    );

    // Alive-member control: the mechanism error stands, no probe, no
    // eviction.
    assert_eq!(
        invalid_encrypt_init_rv(control),
        baseline_mech_rv,
        "a live member must keep the mechanism error"
    );
    assert!(state::is_session_known(control), "the live control must stay known");
}

// Q01 round 5 (M): message-capability recovery — a client-deadline
// singular close (DeadlineExceeded -> FUNCTION_FAILED/Transport) fails
// the cached message qualification closed via the transport hook, but the
// next message call re-qualifies from a fresh daemon advertisement
// instead of failing locally, so a surviving in-flight message op
// continues end to end after transient settlement reactivates the
// member. Without the recovery the continuation answers local
// FUNCTION_NOT_SUPPORTED for the rest of the initialized lifetime.
#[test]
fn timed_out_close_requalifies_message_capability_for_surviving_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    let daemon = TestDaemon::shared();

    // An in-flight GCM message op (shape recorded, daemon-side op live).
    let key = create_object(session);
    let mut iv = [0x11_u8; 12];
    let mut tag = [0_u8; 16];
    let mut parameter = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 96,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
        ulParameterLen: std::mem::size_of_val(&parameter) as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "setup: the message init must install the in-flight op"
    );
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "setup: the message shape must be recorded"
    );

    // Deadline close with transient late settlement (alive-twin pattern).
    daemon.backend.set_close_session_delay(Duration::from_millis(800));
    daemon.backend.inject_close_error(CkRv::FUNCTION_FAILED);
    set_shim_rpc_timeout(Duration::from_millis(200));
    let rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_session_delay();
    set_shim_rpc_timeout(DEFAULT_RPC_TIMEOUT);
    // The injected error stays armed: the late completion must observe
    // the transient failure (cleared right after the poll below).

    assert_eq!(
        rv, CKR_FUNCTION_FAILED as CK_RV,
        "a deadline close must answer transport FUNCTION_FAILED"
    );
    assert!(state::is_session_known(session), "a deadline close must retain the handle");
    assert!(state::is_session_suspect(session), "a deadline close must mark the handle suspect");
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a deadline close must preserve authoritative shape state",
    );
    assert!(
        !crate::interface_probe::pointer_safe_message_parameters(),
        "a transport failure must fail the cached message qualification closed"
    );

    // Late transient settlement reactivates the mapping (polled, then
    // the injection clears before any assert can leak it).
    let alive_rv = poll_session_info_rv(session, CKR_OK as CK_RV, Duration::from_secs(10));
    daemon.backend.clear_close_error();
    assert_eq!(
        alive_rv, CKR_OK as CK_RV,
        "the late transient settlement must reactivate the member"
    );

    // Continuation: a real message call must re-qualify the capability
    // from the fresh advertisement and reach the daemon — never answer
    // local FUNCTION_NOT_SUPPORTED for the surviving native operation.
    let data_before = daemon.backend.data_op_call_count();
    let input = [0x22_u8; 8];
    let mut output = [0u8; 32];
    let mut output_len = output.len() as CK_ULONG;
    let cont_rv = unsafe {
        dispatch::general::c_encrypt_message(
            session,
            (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
            std::mem::size_of_val(&parameter) as CK_ULONG,
            std::ptr::null_mut(),
            0,
            input.as_ptr() as CK_BYTE_PTR,
            input.len() as CK_ULONG,
            output.as_mut_ptr(),
            &mut output_len,
        )
    };
    assert_eq!(
        cont_rv, CKR_OK as CK_RV,
        "the survivor's in-flight message op must continue after timeout+reconnect"
    );
    assert!(
        daemon.backend.data_op_call_count() > data_before,
        "the continuation must reach the backend, not fail locally"
    );
    assert!(state::is_session_known(session), "an alive verdict must keep the handle");
    assert!(
        crate::interface_probe::pointer_safe_message_parameters(),
        "a successful continuation must leave the re-qualified capability installed"
    );

    // The restored qualification persists: a second continuation runs
    // without re-qualifying.
    let mut output2 = [0u8; 32];
    let mut output2_len = output2.len() as CK_ULONG;
    let cont2_rv = unsafe {
        dispatch::general::c_encrypt_message(
            session,
            (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
            std::mem::size_of_val(&parameter) as CK_ULONG,
            std::ptr::null_mut(),
            0,
            input.as_ptr() as CK_BYTE_PTR,
            input.len() as CK_ULONG,
            output2.as_mut_ptr(),
            &mut output2_len,
        )
    };
    assert_eq!(
        cont2_rv, CKR_OK as CK_RV,
        "the re-qualified capability must persist for follow-up message calls"
    );

    // Cleanup closes terminally now that the late completion landed.
    assert_eq!(
        unsafe { dispatch::general::c_close_session(session) },
        CKR_OK as CK_RV,
        "a retry after transient settlement must close"
    );
}

// Q01 round 6 (M2): message-flag `C_SessionCancel` routes through the
// qualified gate, so a cancel issued after a client-deadline close
// reconnects and re-qualifies instead of answering local
// FUNCTION_NOT_SUPPORTED for the surviving native operation. The cancel
// is the FIRST message-path call after reactivation — no continuation
// may mask the defect by requalifying first (the pre-fix raw check in
// `c_session_cancel` fails this test with FNS).
#[test]
fn timed_out_close_cancel_recovers_message_capability_for_surviving_operation() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let session = shim.open_additional_session();
    let daemon = TestDaemon::shared();

    // An in-flight GCM message op (shape recorded, daemon-side op live).
    let key = create_object(session);
    let mut iv = [0x11_u8; 12];
    let mut tag = [0_u8; 16];
    let mut parameter = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 96,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: (&mut parameter as *mut CK_GCM_MESSAGE_PARAMS).cast(),
        ulParameterLen: std::mem::size_of_val(&parameter) as CK_ULONG,
    };
    assert_eq!(
        unsafe { dispatch::general::c_message_encrypt_init(session, &mut mechanism, key) },
        CKR_OK as CK_RV,
        "setup: the message init must install the in-flight op"
    );
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "setup: the message shape must be recorded"
    );

    // Deadline close with transient late settlement (alive-twin pattern).
    daemon.backend.set_close_session_delay(Duration::from_millis(800));
    daemon.backend.inject_close_error(CkRv::FUNCTION_FAILED);
    set_shim_rpc_timeout(Duration::from_millis(200));
    let rv = unsafe { dispatch::general::c_close_session(session) };
    daemon.backend.clear_close_session_delay();
    set_shim_rpc_timeout(DEFAULT_RPC_TIMEOUT);
    // The injected error stays armed: the late completion must observe
    // the transient failure (cleared right after the poll below).

    assert_eq!(
        rv, CKR_FUNCTION_FAILED as CK_RV,
        "a deadline close must answer transport FUNCTION_FAILED"
    );
    assert!(state::is_session_known(session), "a deadline close must retain the handle");
    assert!(state::is_session_suspect(session), "a deadline close must mark the handle suspect");
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        Some(MessageParameterShape::Gcm),
        "a deadline close must preserve authoritative shape state",
    );
    assert!(
        !crate::interface_probe::pointer_safe_message_parameters(),
        "a transport failure must fail the cached message qualification closed"
    );

    // Late transient settlement reactivates the mapping (polled, then
    // the injection clears before any assert can leak it).
    let alive_rv = poll_session_info_rv(session, CKR_OK as CK_RV, Duration::from_secs(10));
    daemon.backend.clear_close_error();
    assert_eq!(
        alive_rv, CKR_OK as CK_RV,
        "the late transient settlement must reactivate the member"
    );

    // Cancel FIRST: no message continuation runs before it, so only the
    // qualified gate can recover the dropped qualification. A raw cached
    // check answers local FUNCTION_NOT_SUPPORTED here forever.
    let lifecycle_before = daemon.backend.message_lifecycle_call_count();
    let cancel_rv = unsafe { dispatch::general::c_session_cancel(session, CKF_MESSAGE_ENCRYPT) };
    assert_eq!(
        cancel_rv, CKR_OK as CK_RV,
        "cancel after timeout+reconnect must requalify and reach the backend, \
         not fail locally with FUNCTION_NOT_SUPPORTED"
    );
    assert!(
        daemon.backend.message_lifecycle_call_count() > lifecycle_before,
        "the cancel must reach the backend, not fail locally"
    );
    assert_eq!(
        test_message_shape(session, state::MessageOperation::Encrypt),
        None,
        "a successful cancel must clear the selected shape"
    );
    assert!(
        crate::interface_probe::pointer_safe_message_parameters(),
        "a successful cancel must leave the re-qualified capability installed"
    );

    // Cleanup closes terminally now that the late completion landed.
    assert_eq!(
        unsafe { dispatch::general::c_close_session(session) },
        CKR_OK as CK_RV,
        "a retry after transient settlement must close"
    );
}

// Q01 maintained oracle: a decoded transient close-all failure must keep
// the slot's live sessions usable — the daemon stays authoritative and the
// next Init reaches the backend instead of failing locally.
#[test]
fn correctness_close_all_transient_failure_preserves_live_session() {
    let _guard = shim_state_test_guard();
    let shim = ShimSession::new();
    let daemon = TestDaemon::shared();
    daemon.backend.inject_close_error(CkRv::FUNCTION_FAILED);
    let close_rv = unsafe { dispatch::general::c_close_all_sessions(shim.slot_id) };
    daemon.backend.clear_close_error();
    assert_eq!(close_rv, CKR_FUNCTION_FAILED as CK_RV);
    let mut info = std::mem::MaybeUninit::<CK_SESSION_INFO>::uninit();
    let info_rv = unsafe { dispatch::general::c_get_session_info(shim.session, info.as_mut_ptr()) };
    assert_eq!(info_rv, CKR_OK as CK_RV, "daemon/provider session survived the failure");
    let mut mechanism = sha256_mechanism();
    let digest_rv = unsafe { dispatch::general::c_digest_init(shim.session, &mut mechanism) };
    assert_eq!(
        digest_rv, CKR_OK as CK_RV,
        "a live session must admit a valid Init after failed CloseAllSessions"
    );
}

/// Q03 phase 1 — valid token-label preservation: direct/proxy comparisons.
///
/// A valid 32-byte caller label must round-trip byte-exact through the
/// proxy: the shim forwards the label (trailing ASCII spaces are the
/// PKCS#11 blank padding, implied rather than stored) and the daemon
/// re-pads it, so `C_GetTokenInfo` must return the original 32 bytes.
/// Only trailing ASCII `0x20` bytes may be dropped in transit; every
/// other byte — tabs, non-ASCII whitespace, multibyte UTF-8, embedded
/// NULs the provider accepts — must survive.
///
/// Each vector runs two legs: a DIRECT `MockBackend` control (proving
/// the mock stores labels verbatim, so any proxy/direct divergence is
/// proxy normalization loss) and the full PROXY leg (shim `C_InitToken`
/// → daemon → mock, read back through shim `C_GetTokenInfo`).
fn q03_pad_label(prefix: &[u8]) -> [u8; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN] {
    assert!(prefix.len() <= pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN);
    let mut label = [b' '; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN];
    label[..prefix.len()].copy_from_slice(prefix);
    label
}

/// DIRECT leg: the mock stores the trimmed label verbatim.
fn q03_direct_control_stores_verbatim(trimmed: &str) {
    let direct = MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::SHA256]);
    direct
        .init_token(CkSlotId(0), Some(b"1234"), InitTokenLabel::text_only(trimmed))
        .expect("direct control accepts the valid label");
    let info = direct.get_token_info(CkSlotId(0)).expect("direct control token info");
    assert_eq!(info.label, trimmed, "direct control stores the label verbatim");
}

/// PROXY leg: full shim → daemon → mock round-trip; returns the 32
/// label bytes observed through `C_GetTokenInfo`.
fn q03_proxy_round_trip_returns_caller_bytes(
    label: &[u8; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN],
) -> [u8; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN] {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = TestDaemon::fresh();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    let so_pin = *b"1234";
    let rv = unsafe {
        dispatch::general::c_init_token(
            shim.slot_id,
            so_pin.as_ptr() as *mut _,
            so_pin.len() as CK_ULONG,
            label.as_ptr() as *mut _,
        )
    };
    assert_eq!(rv, CKR_OK as CK_RV, "C_InitToken succeeds");
    let mut info: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
    let rv = unsafe { dispatch::general::c_get_token_info(shim.slot_id, &mut info) };
    assert_eq!(rv, CKR_OK as CK_RV, "C_GetTokenInfo succeeds");
    info.label
}

/// Q03 phase 1: plain ASCII labels round-trip byte-exact.
#[test]
fn q03_ascii_label_round_trips_byte_exact() {
    let label = q03_pad_label(b"hello");
    q03_direct_control_stores_verbatim("hello");
    assert_eq!(
        q03_proxy_round_trip_returns_caller_bytes(&label),
        label,
        "proxy must return the 32 caller bytes"
    );
}

/// Q03 phase 1: multibyte UTF-8 labels round-trip byte-exact.
#[test]
fn q03_multibyte_label_round_trips_byte_exact() {
    let label = q03_pad_label("tökén-héllo".as_bytes());
    q03_direct_control_stores_verbatim("tökén-héllo");
    assert_eq!(
        q03_proxy_round_trip_returns_caller_bytes(&label),
        label,
        "proxy must return the 32 caller bytes"
    );
}

/// Q03 phase 1: a full 32-byte label (no padding) round-trips byte-exact.
#[test]
fn q03_full_32_byte_label_round_trips_byte_exact() {
    let label = *b"0123456789abcdef0123456789abcdef";
    q03_direct_control_stores_verbatim("0123456789abcdef0123456789abcdef");
    assert_eq!(
        q03_proxy_round_trip_returns_caller_bytes(&label),
        label,
        "proxy must return the 32 caller bytes"
    );
}

/// Q03 phase 1: a trailing TAB is caller bytes, not padding — it must
/// survive (pre-fix `trim_end` strips it: RED).
#[test]
fn q03_trailing_tab_label_round_trips_byte_exact() {
    let label = q03_pad_label(b"A\t");
    q03_direct_control_stores_verbatim("A\t");
    assert_eq!(
        q03_proxy_round_trip_returns_caller_bytes(&label),
        label,
        "proxy must preserve the trailing TAB"
    );
}

/// Q03 phase 1: trailing non-ASCII whitespace (NBSP) must survive
/// (pre-fix Unicode `trim_end` strips it: RED).
#[test]
fn q03_trailing_nbsp_label_round_trips_byte_exact() {
    let label = q03_pad_label("B\u{a0}".as_bytes());
    q03_direct_control_stores_verbatim("B\u{a0}");
    assert_eq!(
        q03_proxy_round_trip_returns_caller_bytes(&label),
        label,
        "proxy must preserve the trailing NBSP"
    );
}

/// Q03 phase 1: an all-spaces label is the empty label; re-padding must
/// reproduce the 32 caller bytes.
#[test]
fn q03_all_spaces_label_round_trips_byte_exact() {
    let label = [b' '; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN];
    q03_direct_control_stores_verbatim("");
    assert_eq!(
        q03_proxy_round_trip_returns_caller_bytes(&label),
        label,
        "proxy must return the 32 caller bytes"
    );
}

/// Q03 phase 1: an embedded NUL the provider accepts must survive (the
/// mock accepts it; real providers may refuse — that refusal must then
/// propagate, never be normalized away).
#[test]
fn q03_embedded_nul_label_round_trips_byte_exact() {
    let label = q03_pad_label(b"C\0D");
    q03_direct_control_stores_verbatim("C\0D");
    assert_eq!(
        q03_proxy_round_trip_returns_caller_bytes(&label),
        label,
        "proxy must preserve the embedded NUL"
    );
}

/// Q03 phase 2: a NULL `pLabel` is forwarded to the provider — never
/// rewritten to the empty label. The mock decides like observed stock
/// SoftHSM2 (`CKR_ARGUMENTS_BAD`, stored label unchanged); a real
/// provider's own RV propagates instead of any proxy-side rewrite.
#[test]
fn q03_null_label_reaches_provider_without_rewrite() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = TestDaemon::fresh();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    let so_pin = *b"1234";
    let mut before: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
    let rv = unsafe { dispatch::general::c_get_token_info(shim.slot_id, &mut before) };
    assert_eq!(rv, CKR_OK as CK_RV, "baseline C_GetTokenInfo succeeds");
    let requested_before = daemon.backend.init_token_requested_slots().len();
    let rv = unsafe {
        dispatch::general::c_init_token(
            shim.slot_id,
            so_pin.as_ptr() as *mut _,
            so_pin.len() as CK_ULONG,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(
        rv, CKR_ARGUMENTS_BAD as CK_RV,
        "NULL label must reach the provider, never rewrite to the empty label"
    );
    assert_eq!(
        daemon.backend.init_token_requested_slots().len(),
        requested_before + 1,
        "the provider decided the NULL label — the backend was reached"
    );
    let mut after: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
    let rv = unsafe { dispatch::general::c_get_token_info(shim.slot_id, &mut after) };
    assert_eq!(rv, CKR_OK as CK_RV, "C_GetTokenInfo succeeds");
    assert_eq!(
        after.label, before.label,
        "provider NULL refusal leaves the stored label unchanged"
    );
}

/// Q03 phase 2: invalid-encoding label bytes are forwarded verbatim —
/// never U+FFFD-substituted on the `C_InitToken` path. The mock
/// accepts them like observed stock SoftHSM2; verbatim storage is
/// asserted through the mock's byte-exact label store.
#[test]
fn q03_invalid_utf8_label_forwards_verbatim() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = TestDaemon::fresh();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    let so_pin = *b"1234";
    let label = q03_pad_label(b"BAD\xff");
    let rv = unsafe {
        dispatch::general::c_init_token(
            shim.slot_id,
            so_pin.as_ptr() as *mut _,
            so_pin.len() as CK_ULONG,
            label.as_ptr() as *mut _,
        )
    };
    assert_eq!(rv, CKR_OK as CK_RV, "provider accepts invalid-encoding label bytes");
    let slot = *daemon.backend.init_token_requested_slots().last().expect("backend reached");
    assert_eq!(
        daemon.backend.token_label_bytes(slot),
        Some(label),
        "invalid-encoding bytes are stored verbatim"
    );
    // Documented readback limit (NOT the InitToken path): the
    // `C_GetTokenInfo` readback stays on the pre-existing lossy
    // `String` path end to end (`CkTokenInfo.label` is a `String`;
    // the FFI backend renders it with `from_utf8_lossy` too), so it
    // shows the compat text while the stored bytes stay verbatim.
    let mut info: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
    let rv = unsafe { dispatch::general::c_get_token_info(shim.slot_id, &mut info) };
    assert_eq!(rv, CKR_OK as CK_RV, "C_GetTokenInfo succeeds");
    assert_eq!(
        info.label,
        q03_pad_label("BAD\u{fffd}".as_bytes()),
        "readback shows the compat text (documented lossy-readback limit)"
    );
}

/// Q03 phase 2 old-daemon simulation: forces the shared client's
/// exact-label cache to legacy 0 in scope (a fresh `ShimSession`
/// probes to 1 against the test daemon) and restores 1 on drop. The
/// caller must hold `shim_state_test_guard`; a fresh `ShimSession`
/// re-probes (to 1) anyway, so a leak could only affect the current
/// test. Mirrors `R23LegacyGuard` (the init-token gate lives in the
/// client, so only the client edge needs injection).
struct Q03LegacyLabelGuard;

impl Q03LegacyLabelGuard {
    fn simulate_old_daemon() -> Self {
        state::runtime().block_on(async {
            state::client().lock().await.set_exact_token_label_version_for_tests(0);
        });
        let version = state::runtime()
            .block_on(async { state::client().lock().await.exact_token_label_version() });
        assert_eq!(version, 0, "legacy simulation must force capability 0");
        Self
    }
}

impl Drop for Q03LegacyLabelGuard {
    fn drop(&mut self) {
        state::runtime().block_on(async {
            state::client().lock().await.set_exact_token_label_version_for_tests(1);
        });
    }
}

/// Q03 phase 2: production discovery feeds the exact-label
/// capability — a fresh session against the test daemon negotiates
/// v1 with no injection (mirror of the R23 v1 proof).
#[test]
fn q03_production_discovery_negotiates_exact_labels() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = TestDaemon::fresh();
    let _shim = ShimSession::with_endpoint(&daemon.endpoint);
    let version = state::runtime()
        .block_on(async { state::client().lock().await.exact_token_label_version() });
    assert_eq!(version, 1, "production discovery must advertise exact-label v1");
}

/// Q03 phase 2 interop (old/new peer matrix, valid labels): the
/// exact path (negotiated) and the string path (legacy-forced) store
/// byte-identical labels for every valid vector — both directions of
/// the same invariant.
#[test]
fn q03_valid_label_exact_and_string_paths_agree() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = TestDaemon::fresh();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    let so_pin = *b"1234";
    for raw in [
        q03_pad_label(b"hello"),
        q03_pad_label("tökén-héllo".as_bytes()),
        *b"0123456789abcdef0123456789abcdef",
        q03_pad_label(b"A\t"),
        q03_pad_label("B\u{a0}".as_bytes()),
        [b' '; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN],
        q03_pad_label(b"C\0D"),
    ] {
        // Negotiated: the exact path.
        let rv = unsafe {
            dispatch::general::c_init_token(
                shim.slot_id,
                so_pin.as_ptr() as *mut _,
                so_pin.len() as CK_ULONG,
                raw.as_ptr() as *mut _,
            )
        };
        assert_eq!(rv, CKR_OK as CK_RV, "negotiated C_InitToken succeeds for {raw:02x?}");
        let slot = *daemon.backend.init_token_requested_slots().last().expect("backend reached");
        let via_exact = daemon.backend.token_label_bytes(slot);
        // Legacy-forced: the string path.
        let _legacy = Q03LegacyLabelGuard::simulate_old_daemon();
        let rv = unsafe {
            dispatch::general::c_init_token(
                shim.slot_id,
                so_pin.as_ptr() as *mut _,
                so_pin.len() as CK_ULONG,
                raw.as_ptr() as *mut _,
            )
        };
        assert_eq!(rv, CKR_OK as CK_RV, "legacy C_InitToken succeeds for {raw:02x?}");
        let slot = *daemon.backend.init_token_requested_slots().last().expect("backend reached");
        let via_string = daemon.backend.token_label_bytes(slot);
        drop(_legacy);
        assert_eq!(via_exact, Some(raw), "exact path stores {raw:02x?} byte-exact");
        assert_eq!(
            via_string, via_exact,
            "string path stores {raw:02x?} byte-identically to the exact path"
        );
    }
}

/// Q03 phase 2 (old/new peer matrix): unnegotiated, a NULL label
/// fails closed locally with `CKR_ARGUMENTS_BAD` before any RPC —
/// never rewritten to the empty label.
#[test]
fn q03_unnegotiated_null_label_fails_closed_before_any_rpc() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = TestDaemon::fresh();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    let _legacy = Q03LegacyLabelGuard::simulate_old_daemon();
    let requested_before = daemon.backend.init_token_requested_slots().len();
    let so_pin = *b"1234";
    let rv = unsafe {
        dispatch::general::c_init_token(
            shim.slot_id,
            so_pin.as_ptr() as *mut _,
            so_pin.len() as CK_ULONG,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(
        rv, CKR_ARGUMENTS_BAD as CK_RV,
        "unnegotiated NULL must fail closed, never rewrite to empty"
    );
    assert_eq!(
        daemon.backend.init_token_requested_slots().len(),
        requested_before,
        "local refusal sends no RPC and reaches no backend"
    );
}

/// Q03 phase 2 (old/new peer matrix): unnegotiated, invalid-encoding
/// label bytes fail closed locally with `CKR_ARGUMENTS_BAD` before
/// any RPC — never U+FFFD-substituted.
#[test]
fn q03_unnegotiated_invalid_label_fails_closed_before_any_rpc() {
    let _guard = shim_state_test_guard();
    let _saved = R5SavedEndpoint::capture();
    let daemon = TestDaemon::fresh();
    let shim = ShimSession::with_endpoint(&daemon.endpoint);
    let _legacy = Q03LegacyLabelGuard::simulate_old_daemon();
    let requested_before = daemon.backend.init_token_requested_slots().len();
    let so_pin = *b"1234";
    let label = q03_pad_label(b"BAD\xff");
    let rv = unsafe {
        dispatch::general::c_init_token(
            shim.slot_id,
            so_pin.as_ptr() as *mut _,
            so_pin.len() as CK_ULONG,
            label.as_ptr() as *mut _,
        )
    };
    assert_eq!(
        rv, CKR_ARGUMENTS_BAD as CK_RV,
        "unnegotiated invalid bytes must fail closed, never substitute"
    );
    assert_eq!(
        daemon.backend.init_token_requested_slots().len(),
        requested_before,
        "local refusal sends no RPC and reaches no backend"
    );
}
