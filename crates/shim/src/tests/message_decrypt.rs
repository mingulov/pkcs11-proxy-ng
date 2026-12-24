//! Message decryption and authenticated unwrap through the function table that
//! an application gets from `C_GetInterface`.
//!
//! The mock provider verifies tags and the order of the calls here
//! (`set_strict_message_decrypt`), so a refused call is the provider's answer.

use pkcs11_proxy_ng_backend::MockBackend;
use pkcs11_proxy_ng_backend::mock::{MOCK_MESSAGE_TAG_BYTE, MockMessageLifecycleAction};
use pkcs11_proxy_ng_types::CkRv;

use super::output_semantics::{ShimSession, TestDaemon, create_object};
use super::*;

const TAG: [u8; 16] = [MOCK_MESSAGE_TAG_BYTE; 16];
const IV: [u8; 12] = [0x11; 12];
const AAD: [u8; 5] = *b"extra";
const PLAIN: [u8; 8] = *b"plain me";
/// Fills outputs that a call must leave alone.
const CANARY: u8 = 0xC3;
const PARAMETER_LEN: CK_ULONG = std::mem::size_of::<CK_GCM_MESSAGE_PARAMS>() as CK_ULONG;

/// The mock provider's cipher.
fn encrypted(plain: &[u8]) -> Vec<u8> {
    plain.iter().map(|byte| byte ^ 0x42).collect()
}

/// One application: a session, a key and the 3.2 function table.
/// Fields drop in this order, so the checks end after the session.
struct App {
    shim: ShimSession,
    key: CK_OBJECT_HANDLE,
    table: CK_FUNCTION_LIST_3_2,
    _strict: Strict,
    _guard: MutexGuard<'static, ()>,
}

struct Strict;

impl Drop for Strict {
    fn drop(&mut self) {
        backend().set_strict_message_decrypt(false);
    }
}

fn backend() -> &'static MockBackend {
    &TestDaemon::shared().backend
}

/// A GCM message parameter whose IV and tag buffers a test can inspect.
struct Gcm {
    iv: [u8; 12],
    tag: [u8; 16],
}

impl Gcm {
    fn new(tag: [u8; 16]) -> Self {
        Self { iv: IV, tag }
    }

    fn params(&mut self) -> CK_GCM_MESSAGE_PARAMS {
        CK_GCM_MESSAGE_PARAMS {
            pIv: self.iv.as_mut_ptr(),
            ulIvLen: self.iv.len() as CK_ULONG,
            ulIvFixedBits: 0,
            ivGenerator: CKG_NO_GENERATE,
            pTag: self.tag.as_mut_ptr(),
            ulTagBits: 128,
        }
    }
}

/// What a decrypt call returned and left in the caller's memory.
#[derive(Debug, PartialEq)]
struct Seen {
    rv: CK_RV,
    out: Vec<u8>,
    len: CK_ULONG,
}

impl Seen {
    /// A refused call that wrote nothing.
    fn untouched(rv: CK_RV, capacity: usize) -> Self {
        Self { rv, out: vec![CANARY; capacity], len: capacity as CK_ULONG }
    }
}

fn wrong_tag() -> [u8; 16] {
    let mut tag = TAG;
    tag[15] ^= 1;
    tag
}

fn gcm_mechanism(params: &mut CK_GCM_MESSAGE_PARAMS) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: std::ptr::from_mut(params).cast(),
        ulParameterLen: PARAMETER_LEN,
    }
}

impl App {
    fn new() -> Self {
        let guard = shim_state_test_guard();
        backend().set_strict_message_decrypt(true);
        let shim = ShimSession::with_endpoint(&TestDaemon::shared().endpoint);
        let mut version = CK_VERSION { major: 3, minor: 2 };
        let mut interface: *mut CK_INTERFACE = std::ptr::null_mut();
        let rv = unsafe { C_GetInterface(std::ptr::null_mut(), &mut version, &mut interface, 0) };
        assert_eq!(rv, CKR_OK);
        let table =
            unsafe { (*interface).pFunctionList.cast::<CK_FUNCTION_LIST_3_2>().read_unaligned() };
        let key = create_object(shim.session);
        Self { shim, key, table, _strict: Strict, _guard: guard }
    }

    /// `C_MessageDecryptInit` for AES-GCM.
    fn init(&self) {
        let mut gcm = Gcm::new([0; 16]);
        let mut params = gcm.params();
        let mut mechanism = gcm_mechanism(&mut params);
        assert_eq!(self.init_with(&mut mechanism, self.key), CKR_OK);
    }

    fn init_with(&self, mechanism: CK_MECHANISM_PTR, key: CK_OBJECT_HANDLE) -> CK_RV {
        unsafe { self.table.C_MessageDecryptInit.unwrap()(self.shim.session, mechanism, key) }
    }

    fn finish(&self) -> CK_RV {
        unsafe { self.table.C_MessageDecryptFinal.unwrap()(self.shim.session) }
    }

    /// `C_DecryptMessage` with `capacity` bytes of output, or a size query.
    fn decrypt(&self, tag: [u8; 16], capacity: Option<usize>) -> Seen {
        self.data_call(tag, capacity, |params, input, out, len| unsafe {
            self.table.C_DecryptMessage.unwrap()(
                self.shim.session,
                params,
                PARAMETER_LEN,
                AAD.as_ptr().cast_mut(),
                AAD.len() as CK_ULONG,
                input.as_mut_ptr(),
                input.len() as CK_ULONG,
                out,
                len,
            )
        })
    }

    fn begin(&self) -> CK_RV {
        let mut gcm = Gcm::new([CANARY; 16]);
        let mut params = gcm.params();
        let rv = unsafe {
            self.table.C_DecryptMessageBegin.unwrap()(
                self.shim.session,
                std::ptr::from_mut(&mut params).cast(),
                PARAMETER_LEN,
                AAD.as_ptr().cast_mut(),
                AAD.len() as CK_ULONG,
            )
        };
        assert_eq!((gcm.iv, gcm.tag), (IV, [CANARY; 16]), "Begin writes no parameter");
        rv
    }

    fn next(&self, tag: [u8; 16], capacity: Option<usize>, flags: CK_FLAGS) -> Seen {
        self.data_call(tag, capacity, |params, input, out, len| unsafe {
            self.table.C_DecryptMessageNext.unwrap()(
                self.shim.session,
                params,
                PARAMETER_LEN,
                input.as_mut_ptr(),
                input.len() as CK_ULONG,
                out,
                len,
                flags,
            )
        })
    }

    /// Run one data call and check that it left all its inputs alone.
    fn data_call(
        &self,
        tag: [u8; 16],
        capacity: Option<usize>,
        call: impl FnOnce(CK_VOID_PTR, &mut [u8], CK_BYTE_PTR, CK_ULONG_PTR) -> CK_RV,
    ) -> Seen {
        let mut gcm = Gcm::new(tag);
        let mut params = gcm.params();
        let mut input = encrypted(&PLAIN);
        let mut out = vec![CANARY; capacity.unwrap_or(0)];
        let mut len = capacity.map_or(99, |n| n as CK_ULONG);
        let pointer = capacity.map_or(std::ptr::null_mut(), |_| out.as_mut_ptr());
        let rv = call(std::ptr::from_mut(&mut params).cast(), &mut input, pointer, &mut len);
        assert_eq!((gcm.iv, gcm.tag), (IV, tag), "decryption only reads the IV and the tag");
        assert_eq!(input, encrypted(&PLAIN), "the ciphertext is an input");
        Seen { rv, out, len }
    }

    /// `C_UnwrapKeyAuthenticated` with AES-GCM; returns the value and the
    /// caller's key handle, which starts as `CANARY`.
    fn unwrap(&self, key: CK_OBJECT_HANDLE, tag: [u8; 16]) -> (CK_RV, CK_OBJECT_HANDLE) {
        let mut gcm = Gcm::new(tag);
        let mut params = gcm.params();
        let mut mechanism = gcm_mechanism(&mut params);
        let mut wrapped = [7_u8; 24];
        let mut class: CK_OBJECT_CLASS = CKO_SECRET_KEY;
        let mut template = [CK_ATTRIBUTE {
            type_: CKA_CLASS,
            pValue: std::ptr::from_mut(&mut class).cast(),
            ulValueLen: std::mem::size_of_val(&class) as CK_ULONG,
        }];
        let mut handle = CK_OBJECT_HANDLE::from(CANARY);
        let rv = unsafe {
            self.table.C_UnwrapKeyAuthenticated.unwrap()(
                self.shim.session,
                &mut mechanism,
                key,
                wrapped.as_mut_ptr(),
                wrapped.len() as CK_ULONG,
                template.as_mut_ptr(),
                1,
                AAD.as_ptr().cast_mut(),
                AAD.len() as CK_ULONG,
                &mut handle,
            )
        };
        assert_eq!((gcm.iv, gcm.tag), (IV, tag), "unwrap only reads the IV and the tag");
        assert_eq!(wrapped, [7; 24]);
        (rv, handle)
    }
}

#[test]
fn one_shot_decrypts_after_a_size_query_and_a_short_buffer() {
    let app = App::new();
    app.init();
    assert_eq!(app.decrypt(TAG, None), Seen { rv: CKR_OK, out: vec![], len: 8 });
    assert_eq!(
        app.decrypt(TAG, Some(4)),
        Seen { rv: CKR_BUFFER_TOO_SMALL, out: vec![CANARY; 4], len: 8 }
    );
    let mut expected = PLAIN.to_vec();
    expected.extend([CANARY; 2]);
    assert_eq!(app.decrypt(TAG, Some(10)), Seen { rv: CKR_OK, out: expected, len: 8 });
    // One init serves many messages.
    assert_eq!(app.decrypt(TAG, Some(8)), Seen { rv: CKR_OK, out: PLAIN.to_vec(), len: 8 });
    assert_eq!(app.finish(), CKR_OK);
}

#[test]
fn a_wrong_tag_releases_no_plaintext_and_keeps_the_operation() {
    let app = App::new();
    app.init();
    let refused = Seen::untouched(CKR_AEAD_DECRYPT_FAILED, 8);
    assert_eq!(app.decrypt(wrong_tag(), Some(8)), refused);
    assert_eq!(app.decrypt(TAG, Some(8)).rv, CKR_OK, "the next message still works");

    assert_eq!(app.begin(), CKR_OK);
    assert_eq!(app.next(wrong_tag(), Some(8), CKF_END_OF_MESSAGE), refused);
    assert_eq!(app.begin(), CKR_OK, "the refused message is over");
    assert_eq!(app.next(TAG, Some(8), CKF_END_OF_MESSAGE).rv, CKR_OK);
    assert_eq!(app.finish(), CKR_OK);
}

#[test]
fn multi_part_decrypts_after_a_size_query_and_a_short_buffer() {
    let app = App::new();
    app.init();
    assert_eq!(app.begin(), CKR_OK);
    assert_eq!(app.next(wrong_tag(), None, 0), Seen { rv: CKR_OK, out: vec![], len: 8 });
    assert_eq!(
        app.next(wrong_tag(), Some(3), 0),
        Seen { rv: CKR_BUFFER_TOO_SMALL, out: vec![CANARY; 3], len: 8 }
    );
    // The tag counts at the end of the message only.
    let part = Seen { rv: CKR_OK, out: PLAIN.to_vec(), len: 8 };
    assert_eq!(app.next(wrong_tag(), Some(8), 0), part);
    assert_eq!(app.next(TAG, None, CKF_END_OF_MESSAGE).len, 8);
    assert_eq!(app.next(TAG, Some(8), CKF_END_OF_MESSAGE), part);
    assert_eq!(app.finish(), CKR_OK);
}

#[test]
fn calls_in_the_wrong_state_are_refused_without_output() {
    let app = App::new();
    let refused = Seen::untouched(CKR_OPERATION_NOT_INITIALIZED, 8);
    let without_init = |when: &str| {
        assert_eq!(app.decrypt(TAG, Some(8)), refused, "{when}");
        assert_eq!(app.begin(), CKR_OPERATION_NOT_INITIALIZED, "{when}");
        assert_eq!(app.next(TAG, Some(8), CKF_END_OF_MESSAGE), refused, "{when}");
        assert_eq!(app.finish(), CKR_OPERATION_NOT_INITIALIZED, "{when}");
    };
    without_init("before init");

    app.init();
    assert_eq!(app.next(TAG, Some(8), 0), refused, "Next without Begin");
    assert_eq!(app.begin(), CKR_OK);
    assert_eq!(app.begin(), CKR_OPERATION_ACTIVE);
    assert_eq!(app.decrypt(TAG, Some(8)), Seen::untouched(CKR_OPERATION_ACTIVE, 8));
    assert_eq!(app.next(TAG, Some(8), CKF_END_OF_MESSAGE).rv, CKR_OK, "the message survived");
    assert_eq!(app.finish(), CKR_OK);
    without_init("after final");

    app.init();
    assert_eq!(app.init_with(std::ptr::null_mut(), 0), CKR_OK, "a NULL mechanism cancels");
    without_init("after cancel");
}

#[test]
fn a_refused_init_keeps_the_running_operation() {
    let app = App::new();
    app.init();
    let mut gcm = Gcm::new(TAG);
    let mut params = gcm.params();

    let mut mechanism = gcm_mechanism(&mut params);
    // The provider picks the code for an unknown key, this one's is
    // CKR_OBJECT_HANDLE_INVALID.
    assert_eq!(app.init_with(&mut mechanism, 0xDEAD), CKR_OBJECT_HANDLE_INVALID);
    mechanism.ulParameterLen -= 1;
    assert_eq!(app.init_with(&mut mechanism, app.key), CKR_MECHANISM_PARAM_INVALID);

    assert_eq!(app.decrypt(TAG, Some(8)).rv, CKR_OK);
    assert_eq!(app.finish(), CKR_OK);
}

#[test]
fn final_reports_the_provider_error() {
    let app = App::new();
    app.init();
    let fail = |rv| {
        backend().set_next_message_lifecycle_action(MockMessageLifecycleAction::Return(rv));
        app.finish()
    };
    assert_eq!(fail(CkRv::FUNCTION_FAILED), CKR_FUNCTION_FAILED);
    assert_eq!(app.decrypt(TAG, Some(8)).rv, CKR_OK, "the provider kept the operation");
    // After a device error nobody knows the state, so the application starts over.
    assert_eq!(fail(CkRv::DEVICE_ERROR), CKR_DEVICE_ERROR);
    assert_eq!(app.finish(), CKR_OPERATION_NOT_INITIALIZED);
}

#[test]
fn null_pointers_in_message_calls_are_refused_without_output() {
    let app = App::new();
    app.init();
    let null = std::ptr::null_mut::<u8>();
    let session = app.shim.session;
    let mut input = encrypted(&PLAIN);
    let mut out = [CANARY; 8];
    let mut len: CK_ULONG = 8;
    let mut gcm = Gcm::new(TAG);
    let mut params = gcm.params();
    let parameter: CK_VOID_PTR = std::ptr::from_mut(&mut params).cast();
    let (decrypt, begin, next) = (
        app.table.C_DecryptMessage.unwrap(),
        app.table.C_DecryptMessageBegin.unwrap(),
        app.table.C_DecryptMessageNext.unwrap(),
    );

    unsafe {
        // A NULL input with a length.
        let rv = decrypt(
            session,
            parameter,
            PARAMETER_LEN,
            null,
            5,
            input.as_mut_ptr(),
            8,
            out.as_mut_ptr(),
            &mut len,
        );
        assert_eq!(rv, CKR_ARGUMENTS_BAD, "associated data");
        let rv = decrypt(
            session,
            parameter,
            PARAMETER_LEN,
            null,
            0,
            null,
            8,
            out.as_mut_ptr(),
            &mut len,
        );
        assert_eq!(rv, CKR_ARGUMENTS_BAD, "ciphertext");
        assert_eq!(begin(session, parameter, PARAMETER_LEN, null, 5), CKR_ARGUMENTS_BAD);

        // A NULL length pointer.
        let rv = decrypt(
            session,
            parameter,
            PARAMETER_LEN,
            null,
            0,
            input.as_mut_ptr(),
            8,
            out.as_mut_ptr(),
            std::ptr::null_mut(),
        );
        assert_eq!(rv, CKR_ARGUMENTS_BAD, "plaintext length");

        assert_eq!(begin(session, parameter, PARAMETER_LEN, null, 0), CKR_OK);
        let rv = next(session, parameter, PARAMETER_LEN, null, 8, out.as_mut_ptr(), &mut len, 0);
        assert_eq!(rv, CKR_ARGUMENTS_BAD, "ciphertext part");
        let rv = next(
            session,
            parameter,
            PARAMETER_LEN,
            input.as_mut_ptr(),
            8,
            out.as_mut_ptr(),
            std::ptr::null_mut(),
            0,
        );
        assert_eq!(rv, CKR_ARGUMENTS_BAD, "part length");
    }
    assert_eq!((out, len), ([CANARY; 8], 8));
    assert_eq!((gcm.iv, gcm.tag), (IV, TAG));
    // None of this ended the message.
    assert_eq!(app.next(TAG, Some(8), CKF_END_OF_MESSAGE).rv, CKR_OK);
}

#[test]
fn a_closed_session_is_refused_without_output() {
    let mut app = App::new();
    app.init();
    let session = app.shim.session;
    assert_eq!(unsafe { app.table.C_CloseSession.unwrap()(session) }, CKR_OK);
    assert_eq!(app.decrypt(TAG, Some(8)).out, [CANARY; 8]);
    let mut gcm = Gcm::new(TAG);
    let mut params = gcm.params();
    let mut mechanism = gcm_mechanism(&mut params);
    assert_eq!(app.init_with(&mut mechanism, app.key), CKR_SESSION_HANDLE_INVALID);
    let canary = CK_OBJECT_HANDLE::from(CANARY);
    assert_eq!(app.unwrap(app.key, TAG), (CKR_SESSION_HANDLE_INVALID, canary));
    app.shim.session = CK_INVALID_HANDLE;
}

#[test]
fn authenticated_unwrap_returns_a_usable_key() {
    let app = App::new();
    let (rv, key) = app.unwrap(app.key, TAG);
    assert_eq!(rv, CKR_OK);
    assert_ne!(key, CK_OBJECT_HANDLE::from(CANARY));
    // The handle works in later calls.
    let (rv, second) = app.unwrap(key, TAG);
    assert_eq!(rv, CKR_OK);
    assert_ne!(second, key);
    assert_eq!(unsafe { app.table.C_DestroyObject.unwrap()(app.shim.session, key) }, CKR_OK);
}

#[test]
fn a_refused_authenticated_unwrap_creates_nothing_and_leaves_the_handle_alone() {
    let app = App::new();
    let canary = CK_OBJECT_HANDLE::from(CANARY);
    let before = backend().live_object_count();
    assert_eq!(app.unwrap(app.key, wrong_tag()), (CKR_AEAD_DECRYPT_FAILED, canary));
    let (rv, handle) = app.unwrap(0xDEAD, TAG);
    assert_eq!((rv, handle), (CKR_OBJECT_HANDLE_INVALID, canary));
    assert_eq!(backend().live_object_count(), before);
}

#[test]
fn null_pointers_in_authenticated_unwrap_are_refused_without_output() {
    let app = App::new();
    let null = std::ptr::null_mut::<u8>();
    let mut gcm = Gcm::new(TAG);
    let mut params = gcm.params();
    let mut mechanism = gcm_mechanism(&mut params);
    let mut wrapped = [7_u8; 24];
    let mut handle = CK_OBJECT_HANDLE::from(CANARY);
    let before = backend().live_object_count();
    let call = |mechanism: CK_MECHANISM_PTR,
                wrapped: CK_BYTE_PTR,
                template_len: CK_ULONG,
                aad_len: CK_ULONG,
                handle: CK_OBJECT_HANDLE_PTR| unsafe {
        app.table.C_UnwrapKeyAuthenticated.unwrap()(
            app.shim.session,
            mechanism,
            app.key,
            wrapped,
            24,
            std::ptr::null_mut(),
            template_len,
            null,
            aad_len,
            handle,
        )
    };
    let data = wrapped.as_mut_ptr();
    assert_eq!(call(std::ptr::null_mut(), data, 0, 0, &mut handle), CKR_ARGUMENTS_BAD);
    assert_eq!(call(&mut mechanism, data, 0, 0, std::ptr::null_mut()), CKR_ARGUMENTS_BAD);
    assert_eq!(call(&mut mechanism, null, 0, 0, &mut handle), CKR_ARGUMENTS_BAD);
    assert_eq!(call(&mut mechanism, data, 1, 0, &mut handle), CKR_ARGUMENTS_BAD);
    assert_eq!(call(&mut mechanism, data, 0, 5, &mut handle), CKR_ARGUMENTS_BAD);
    assert_eq!(handle, CK_OBJECT_HANDLE::from(CANARY));
    assert_eq!(backend().live_object_count(), before);
}
