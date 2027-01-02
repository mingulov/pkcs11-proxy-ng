//! Operations that the provider finishes later (PKCS#11 3.2, issue #92).
//!
//! On a session opened with `CKF_ASYNC_SESSION` a call may answer `CKR_PENDING`.
//! The provider may then use the buffers of that call until `C_AsyncComplete`
//! says that it is done, and writes the result into the original output buffer.
//! So these buffers must outlive the call: see [`AsyncCall`].

use super::{
    FfiBackend, OperationFamily, call_3x_fn,
    native_domain::OrdinaryGuard,
    output_buffer::{OutputBuffer, ZeroedBuffer},
};
use pkcs11_proxy_ng_types::otp_signature::rebase_otp_signature;
use pkcs11_proxy_ng_types::shape_descriptors::ParamAbi;
use pkcs11_proxy_ng_types::*;
use zeroize::Zeroizing;

/// Whether `C_AsyncComplete` may finish calls of the function `name`: only if
/// this backend kept their buffers, see [`FfiBackend::call_session_bytes_exact`].
/// Calls that only take input keep no copy of it, and a new object would need an
/// owner. A saved operation state must be sealed, which is done only for
/// `C_GetOperationState` itself.
fn can_complete(name: &str) -> bool {
    (1..=u32::MAX)
        .map_while(|number| ByteOutputFunction::try_from(number).ok())
        .filter(|function| {
            !matches!(function, ByteOutputFunction::WrapKey | ByteOutputFunction::GetOperationState)
        })
        .any(|function| function.name() == name)
}

/// The buffers of one pending call. They stay at their address and are wiped
/// when dropped. Dropped only when the provider no longer uses them: it
/// completed or cancelled the operation, started the next one, or closed the
/// session.
pub(super) struct AsyncCall {
    function: ByteOutputFunction,
    _input: Option<Zeroizing<Vec<u8>>>,
    output: OutputBuffer,
    /// What the client declared, or `None` if it passed no buffer.
    capacity: Option<u64>,
    _length: ZeroedBuffer<cryptoki_sys::CK_ULONG>,
    one_time_password: bool,
}

/// Pending calls by session. Only asynchronous sessions have an entry.
pub(super) type AsyncCalls = dashmap::DashMap<u64, Vec<AsyncCall>>;

/// Whether `function` is a step of an operation of `family`.
fn belongs_to(function: ByteOutputFunction, family: OperationFamily) -> bool {
    use ByteOutputFunction as F;
    match family {
        OperationFamily::Sign => {
            matches!(function, F::Sign | F::SignFinal | F::SignEncryptUpdate)
        }
        OperationFamily::SignRecover => function == F::SignRecover,
        OperationFamily::VerifyRecover => function == F::VerifyRecover,
        OperationFamily::Verify => function == F::DecryptVerifyUpdate,
        OperationFamily::Digest => matches!(
            function,
            F::Digest | F::DigestFinal | F::DigestEncryptUpdate | F::DecryptDigestUpdate
        ),
        OperationFamily::Encrypt => matches!(
            function,
            F::Encrypt
                | F::EncryptUpdate
                | F::EncryptFinal
                | F::DigestEncryptUpdate
                | F::SignEncryptUpdate
        ),
        OperationFamily::Decrypt => matches!(
            function,
            F::Decrypt
                | F::DecryptUpdate
                | F::DecryptFinal
                | F::DecryptDigestUpdate
                | F::DecryptVerifyUpdate
        ),
    }
}

impl FfiBackend {
    pub(super) fn remember_async_session(&self, session: CkSessionHandle, flags: u64) {
        if flags & cryptoki_sys::CKF_ASYNC_SESSION as u64 != 0 {
            self.async_calls.insert(session.0, Vec::new());
        }
    }

    /// The provider ended the operation of this family, so it no longer uses
    /// the buffers of its pending calls.
    pub(super) fn retire_async_family(&self, session: CkSessionHandle, family: OperationFamily) {
        if let Some(mut calls) = self.async_calls.get_mut(&session.0) {
            calls.retain(|call| !belongs_to(call.function, family));
        }
    }

    /// The families that a successful `C_SessionCancel` ended.
    pub(super) fn retire_cancelled_async(&self, session: CkSessionHandle, flags: u64) {
        let families = [
            (cryptoki_sys::CKF_ENCRYPT, OperationFamily::Encrypt),
            (cryptoki_sys::CKF_DECRYPT, OperationFamily::Decrypt),
            (cryptoki_sys::CKF_DIGEST, OperationFamily::Digest),
            (cryptoki_sys::CKF_SIGN, OperationFamily::Sign),
            (cryptoki_sys::CKF_SIGN_RECOVER, OperationFamily::SignRecover),
            (cryptoki_sys::CKF_VERIFY, OperationFamily::Verify),
            (cryptoki_sys::CKF_VERIFY_RECOVER, OperationFamily::VerifyRecover),
        ];
        for (flag, family) in families {
            if flags & flag as u64 != 0 {
                self.retire_async_family(session, family);
            }
        }
    }

    /// One call of a session function that returns bytes. In an asynchronous
    /// session the provider gets buffers that can outlive the call.
    ///
    /// The pointers of a one-time password signature become offsets, so no
    /// address of the daemon leaves it (issue #87). If they cannot, the client
    /// gets an error and no signature.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn call_session_bytes_exact<TFunction, F>(
        &self,
        admission: &OrdinaryGuard,
        session: CkSessionHandle,
        name: ByteOutputFunction,
        function: Option<TFunction>,
        spec: &CkOutputBufferSpec,
        input: CkInBuf<'_>,
        mut call: F,
    ) -> CkResult<CkOutputBufferResult>
    where
        TFunction: Copy,
        F: FnMut(
            TFunction,
            CkInBuf<'_>,
            *mut cryptoki_sys::CK_BYTE,
            *mut cryptoki_sys::CK_ULONG,
        ) -> cryptoki_sys::CK_RV,
    {
        let one_time_password =
            matches!(name, ByteOutputFunction::Sign | ByteOutputFunction::SignFinal)
                && self.signs_one_time_password(session);
        let mut address = 0;
        let mut result = if self.async_calls.contains_key(&session.0) {
            let function = Self::require_fn(function)?;
            let (mut output, declared) = Self::prepare_exact_output(spec)?;
            let mut length = ZeroedBuffer::new(1)?;
            length[0] = declared;
            let own = match input {
                CkInBuf::Bytes(bytes) => Some(Zeroizing::new(bytes.to_vec())),
                _ => None,
            };
            let input = own.as_ref().map_or(input, |own| CkInBuf::Bytes(own));
            let output_pointer =
                if spec.buffer_present { output.as_mut_ptr() } else { std::ptr::null_mut() };
            let length_pointer =
                if spec.length_pointer_null { std::ptr::null_mut() } else { length.as_mut_ptr() };
            address = output_pointer.addr() as u64;
            let rv = CkRv(call(function, input, output_pointer, length_pointer) as u64);
            let result = Self::exact_output_result(spec, rv, length[0], &output);
            if rv == CkRv::PENDING
                && let Some(mut calls) = self.async_calls.get_mut(&session.0)
            {
                calls.push(AsyncCall {
                    function: name,
                    _input: own,
                    output,
                    capacity: (spec.buffer_present && !spec.length_pointer_null)
                        .then_some(spec.buffer_len),
                    _length: length,
                    one_time_password,
                });
            }
            result
        } else {
            Self::call_bytes_exact(admission, function, spec, |function, output, length| {
                address = output.addr() as u64;
                call(function, input, output, length)
            })?
        };
        if one_time_password && let Some(signature) = &mut result.value {
            self.end_one_time_password(session);
            Self::otp_pointers_to_offsets(signature, address)?;
        }
        Ok(result)
    }

    fn otp_pointers_to_offsets(signature: &mut SecretBytes, address: u64) -> CkResult<()> {
        let abi = ParamAbi::native().ok_or(CkRv::DEVICE_ERROR)?;
        signature.expose_mut(|bytes| rebase_otp_signature(bytes, abi, address, 0))
    }

    /// `C_AsyncComplete`. Returns the version, the bytes that the provider wrote
    /// into the original output buffer, `ulValue`, and no objects.
    pub(super) fn ffi_async_complete(
        &self,
        session: CkSessionHandle,
        function_name: &str,
    ) -> CkResult<(u64, SecretBytes, u64, CkObjectHandle, CkObjectHandle)> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        if !can_complete(function_name) {
            return Err(CkRv::FUNCTION_NOT_SUPPORTED);
        }
        let name = std::ffi::CString::new(function_name).map_err(|_| CkRv::ARGUMENTS_BAD)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        // The fields are outputs: a provider does not read what the caller left there.
        let mut data = cryptoki_sys::CK_ASYNC_DATA {
            ulVersion: 0,
            pValue: std::ptr::null_mut(),
            ulValue: 0,
            hObject: 0,
            hAdditionalObject: 0,
        };
        call_3x_fn!(
            &admission,
            self,
            func_list_3_2,
            C_AsyncComplete,
            Self::session_handle(session)?,
            name.as_ptr().cast_mut().cast(),
            &mut data
        )?;
        // Done, so the provider no longer uses the buffers of this function's calls.
        let mut call = None;
        if let Some(mut calls) = self.async_calls.get_mut(&session.0) {
            while let Some(index) =
                calls.iter().position(|call| call.function.name() == function_name)
            {
                call = Some(calls.remove(index)); // The last one is the current one.
            }
        }
        let (version, pointer, length) = (data.ulVersion as u64, data.pValue, data.ulValue as u64);
        let (object, additional) = (data.hObject, data.hAdditionalObject);
        if object != 0 || additional != 0 {
            return Err(CkRv::DEVICE_ERROR); // Nobody would own them.
        }
        let mut value = SecretBytes::default();
        // The result is in the original buffer also if the provider did not
        // repeat its address. Without a buffer the call asked for the length.
        let wrote = call.as_ref().is_some_and(|call| call.capacity.is_some() && length != 0);
        if !pointer.is_null() || wrote {
            let call = call.ok_or(CkRv::DEVICE_ERROR)?;
            let inside = call.capacity.is_some_and(|capacity| length <= capacity);
            let original = call.output.as_ptr();
            if !inside || !(pointer.is_null() || pointer.cast_const() == original) {
                return Err(CkRv::DEVICE_ERROR);
            }
            value = SecretBytes::new(call.output.copy(length as usize));
            if call.one_time_password {
                self.end_one_time_password(session);
                Self::otp_pointers_to_offsets(&mut value, original.addr() as u64)?;
            }
        }
        Ok((version, value, length, CkObjectHandle(0), CkObjectHandle(0)))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ffi::ffi_conversion::validated_mechanism_for_tests;
    use crate::traits::Pkcs11Backend;
    use cryptoki_sys::*;
    use std::cell::Cell;

    /// What the provider kept of a pending `C_Digest`, as raw pointers.
    #[derive(Clone, Copy)]
    struct Kept {
        input: *const u8,
        input_len: usize,
        output: *mut u8,
        length: *mut CK_ULONG,
    }

    thread_local! {
        static KEPT: Cell<Option<Kept>> = const { Cell::new(None) };
        /// What `C_AsyncComplete` does when it completes.
        static COMPLETE: Cell<Complete> = const { Cell::new(Complete::Pending) };
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Complete {
        Pending,
        Ok,
        Object,
        NoPointer,
        OtherBuffer,
        TooLong,
    }

    unsafe extern "C" fn open_session(
        _slot: CK_SLOT_ID,
        _flags: CK_FLAGS,
        _application: *mut std::ffi::c_void,
        _notify: CK_NOTIFY,
        session: *mut CK_SESSION_HANDLE,
    ) -> CK_RV {
        unsafe { *session = 7 };
        CKR_OK
    }

    unsafe extern "C" fn close_session(_session: CK_SESSION_HANDLE) -> CK_RV {
        CKR_OK
    }

    unsafe extern "C" fn digest_init(_: CK_SESSION_HANDLE, _: *mut CK_MECHANISM) -> CK_RV {
        CKR_OK
    }

    unsafe extern "C" fn session_cancel(_: CK_SESSION_HANDLE, _: CK_FLAGS) -> CK_RV {
        CKR_OK
    }

    unsafe extern "C" fn digest(
        _session: CK_SESSION_HANDLE,
        input: *mut CK_BYTE,
        input_len: CK_ULONG,
        output: *mut CK_BYTE,
        length: *mut CK_ULONG,
    ) -> CK_RV {
        KEPT.set(Some(Kept { input, input_len: input_len as usize, output, length }));
        CKR_PENDING
    }

    /// Uses the pointers that `C_Digest` kept: Miri and the address sanitizer
    /// see it if the backend has freed them.
    unsafe extern "C" fn async_complete(
        _session: CK_SESSION_HANDLE,
        name: *mut CK_UTF8CHAR,
        data: *mut CK_ASYNC_DATA,
    ) -> CK_RV {
        let complete = COMPLETE.get();
        if complete == Complete::Pending {
            return CKR_PENDING;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(name.cast()) };
        assert_eq!(name, c"C_Digest");
        let Some(kept) = KEPT.take() else { return CKR_OPERATION_NOT_INITIALIZED };
        unsafe {
            for index in 0..kept.input_len {
                kept.output.add(index).write(kept.input.add(index).read() ^ 0xFF);
            }
            kept.length.write(kept.input_len as CK_ULONG);
            (*data).pValue = match complete {
                Complete::OtherBuffer => kept.output.add(1),
                Complete::NoPointer => std::ptr::null_mut(),
                _ => kept.output,
            };
            (*data).ulValue = if complete == Complete::TooLong { 9 } else { kept.input_len as _ };
            (*data).hObject = if complete == Complete::Object { 5 } else { 0 };
        }
        CKR_OK
    }

    struct Fixture {
        backend: FfiBackend,
        _functions: Box<CK_FUNCTION_LIST>,
        _functions_3_0: Box<CK_FUNCTION_LIST_3_0>,
        _functions_3_2: Box<CK_FUNCTION_LIST_3_2>,
    }

    impl Fixture {
        fn new() -> Self {
            KEPT.set(None);
            COMPLETE.set(Complete::Ok);
            let mut functions = Box::new(CK_FUNCTION_LIST::default());
            functions.C_OpenSession = Some(open_session);
            functions.C_CloseSession = Some(close_session);
            functions.C_DigestInit = Some(digest_init);
            functions.C_Digest = Some(digest);
            let mut functions_3_0 = Box::new(CK_FUNCTION_LIST_3_0::default());
            functions_3_0.C_SessionCancel = Some(session_cancel);
            let mut functions_3_2 = Box::new(CK_FUNCTION_LIST_3_2::default());
            functions_3_2.C_AsyncComplete = Some(async_complete);
            let backend = FfiBackend::test_backend_with_tables(
                functions.as_mut(),
                Some(&raw const *functions_3_0),
                Some(&raw const *functions_3_2),
            );
            backend.lifecycle_domain.open_for_tests();
            Self {
                backend,
                _functions: functions,
                _functions_3_0: functions_3_0,
                _functions_3_2: functions_3_2,
            }
        }

        fn open(&self, flags: u64) -> CkSessionHandle {
            self.backend.open_session(CkSlotId(1), CkSessionFlags(flags)).unwrap()
        }

        /// A digest of `input` that is pending in the provider.
        fn digest(&self, session: CkSessionHandle, input: Vec<u8>) {
            self.init(session);
            let spec = CkOutputBufferSpec {
                buffer_present: true,
                buffer_len: 8,
                length_pointer_null: false,
            };
            let result = self.backend.digest_exact(session, CkInBuf::Bytes(&input), &spec).unwrap();
            assert_eq!((result.ck_rv, result.value), (CkRv::PENDING, None));
            // The request of the client is gone when the provider finishes.
        }

        fn init(&self, session: CkSessionHandle) {
            let mechanism = CkMechanism { mechanism_type: CkMechanismType::SHA256, params: None };
            self.backend.digest_init(session, &validated_mechanism_for_tests(&mechanism)).unwrap();
        }

        fn kept_calls(&self, session: CkSessionHandle) -> Option<usize> {
            self.backend.async_calls.get(&session.0).map(|calls| calls.len())
        }
    }

    const ASYNC: u64 = (CKF_SERIAL_SESSION | CKF_ASYNC_SESSION) as u64;

    #[test]
    fn a_pending_call_keeps_its_buffers_until_it_is_completed() {
        let fixture = Fixture::new();
        let session = fixture.open(ASYNC);
        fixture.digest(session, vec![1, 2, 3]);
        let complete = || fixture.backend.async_complete(session, "C_Digest");

        COMPLETE.set(Complete::Pending);
        assert_eq!(complete().unwrap_err(), CkRv::PENDING);
        assert_eq!(fixture.kept_calls(session), Some(1));

        COMPLETE.set(Complete::Ok);
        let (_, value, length, object, additional) = complete().unwrap();
        assert_eq!(value, SecretBytes::from(vec![0xFE, 0xFD, 0xFC]));
        assert_eq!((length, object, additional), (3, CkObjectHandle(0), CkObjectHandle(0)));
        assert_eq!(fixture.kept_calls(session), Some(0));
        assert_eq!(complete().unwrap_err(), CkRv::OPERATION_NOT_INITIALIZED);
    }

    #[test]
    fn a_result_without_its_address_is_not_lost() {
        let fixture = Fixture::new();
        let session = fixture.open(ASYNC);
        fixture.digest(session, vec![1, 2, 3]);
        COMPLETE.set(Complete::NoPointer);
        let (_, value, length, ..) = fixture.backend.async_complete(session, "C_Digest").unwrap();
        assert_eq!((value, length), (SecretBytes::from(vec![0xFE, 0xFD, 0xFC]), 3));
    }

    #[test]
    fn a_result_that_is_not_in_the_original_buffer_is_refused() {
        let fixture = Fixture::new();
        let session = fixture.open(ASYNC);
        for wrong in [Complete::OtherBuffer, Complete::TooLong, Complete::Object] {
            fixture.digest(session, vec![1, 2, 3]);
            COMPLETE.set(wrong);
            let result = fixture.backend.async_complete(session, "C_Digest");
            assert_eq!(result.unwrap_err(), CkRv::DEVICE_ERROR);
        }
    }

    #[test]
    fn buffers_are_released_when_the_provider_ends_the_operation() {
        let fixture = Fixture::new();
        let session = fixture.open(ASYNC);

        fixture.digest(session, vec![1]);
        fixture.backend.session_cancel(session, CkFlags(CKF_SIGN as u64)).unwrap();
        assert_eq!(fixture.kept_calls(session), Some(1), "another operation was cancelled");
        fixture.backend.session_cancel(session, CkFlags(CKF_DIGEST as u64)).unwrap();
        assert_eq!(fixture.kept_calls(session), Some(0));

        fixture.digest(session, vec![1]);
        fixture.init(session);
        assert_eq!(fixture.kept_calls(session), Some(0), "the next operation began");

        fixture.digest(session, vec![1]);
        fixture.backend.close_session(session).unwrap();
        assert_eq!(fixture.kept_calls(session), None);

        // The same handle for an ordinary session.
        let session = fixture.open(CKF_SERIAL_SESSION as u64);
        fixture.digest(session, vec![1]);
        assert_eq!(fixture.kept_calls(session), None);
    }

    /// Nothing keeps their buffers alive, nobody would own their objects, and
    /// nothing would seal the operation state.
    #[test]
    fn calls_with_other_results_are_not_completed() {
        let fixture = Fixture::new();
        let session = fixture.open(ASYNC);
        for name in [
            "C_CreateObject",
            "C_DeriveKey",
            "C_DigestUpdate",
            "C_EncryptMessage",
            "C_GenerateKeyPair",
            "C_GenerateRandom",
            "C_GetOperationState",
            "C_SignUpdate",
            "C_Verify",
            "C_VerifyFinal",
            "C_WrapKey",
            "no function",
        ] {
            let result = fixture.backend.async_complete(session, name);
            assert_eq!(result.unwrap_err(), CkRv::FUNCTION_NOT_SUPPORTED, "{name}");
        }
    }

    #[test]
    fn a_provider_without_the_function_does_not_support_it() {
        let mut functions = Box::new(CK_FUNCTION_LIST::default());
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        backend.lifecycle_domain.open_for_tests();
        let result = backend.async_complete(CkSessionHandle(1), "C_Sign");
        assert_eq!(result.unwrap_err(), CkRv::FUNCTION_NOT_SUPPORTED);
    }
}
