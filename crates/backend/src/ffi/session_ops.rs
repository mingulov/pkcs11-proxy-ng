use super::ffi_conversion::narrow_wire_ulong;
use super::*;

impl FfiBackend {
    pub(super) fn ffi_get_info(&self) -> CkResult<CkInfo> {
        let mut info = cryptoki_sys::CK_INFO::default();
        // Control choke: stateless probe query, forwarded regardless of
        // domain state (providers may still return
        // CKR_CRYPTOKI_NOT_INITIALIZED); retains nothing, needs no admission.
        Self::call_control_unit(unsafe { (*self.func_list).C_GetInfo }, |function| unsafe {
            function(&mut info)
        })?;
        Ok(info_from_ck(&info))
    }

    pub(super) fn ffi_get_slot_list(&self, token_present: bool) -> CkResult<Vec<CkSlotId>> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let token_present_flag =
            if token_present { cryptoki_sys::CK_TRUE } else { cryptoki_sys::CK_FALSE };
        let slots = Self::call_array::<_, cryptoki_sys::CK_SLOT_ID, _>(
            &admission,
            unsafe { (*self.func_list).C_GetSlotList },
            |function, slots, count| unsafe { function(token_present_flag, slots, count) },
        )?;
        Ok(slots.into_iter().map(|x| CkSlotId(x as u64)).collect())
    }

    pub(super) fn ffi_get_slot_info(&self, slot_id: CkSlotId) -> CkResult<CkSlotInfo> {
        let mut info = cryptoki_sys::CK_SLOT_INFO::default();
        let h_slot = Self::slot_id(slot_id)?;
        // Control choke: stateless probe query, forwarded regardless of
        // domain state (providers may still return
        // CKR_CRYPTOKI_NOT_INITIALIZED); retains nothing, needs no admission.
        Self::call_control_unit(unsafe { (*self.func_list).C_GetSlotInfo }, |function| unsafe {
            function(h_slot, &mut info)
        })?;
        Ok(slot_info_from_ck(&info))
    }

    pub(super) fn ffi_get_token_info(&self, slot_id: CkSlotId) -> CkResult<CkTokenInfo> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let mut info = cryptoki_sys::CK_TOKEN_INFO::default();
        let h_slot = Self::slot_id(slot_id)?;
        Self::call_unit(
            &admission,
            unsafe { (*self.func_list).C_GetTokenInfo },
            |function| unsafe { function(h_slot, &mut info) },
        )?;
        Ok(token_info_from_ck(&info))
    }

    pub(super) fn ffi_get_mechanism_list(
        &self,
        slot_id: CkSlotId,
    ) -> CkResult<Vec<CkMechanismType>> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let h_slot = Self::slot_id(slot_id)?;
        let mechanisms = Self::call_array::<_, cryptoki_sys::CK_MECHANISM_TYPE, _>(
            &admission,
            unsafe { (*self.func_list).C_GetMechanismList },
            |function, mechanisms, count| unsafe { function(h_slot, mechanisms, count) },
        )?;
        Ok(mechanisms.into_iter().map(|x| CkMechanismType(x as u64)).collect())
    }

    pub(super) fn ffi_get_mechanism_info(
        &self,
        slot_id: CkSlotId,
        mech: CkMechanismType,
    ) -> CkResult<CkMechanismInfo> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let mut info = cryptoki_sys::CK_MECHANISM_INFO::default();
        let h_slot = Self::slot_id(slot_id)?;
        let h_mech = Self::mechanism_type(mech)?;
        Self::call_unit(
            &admission,
            unsafe { (*self.func_list).C_GetMechanismInfo },
            |function| unsafe { function(h_slot, h_mech, &mut info) },
        )?;
        Ok(mechanism_info_from_ck(&info))
    }

    pub(super) fn ffi_init_token(
        &self,
        slot_id: CkSlotId,
        so_pin: Option<&[u8]>,
        label: InitTokenLabel<'_>,
    ) -> CkResult<()> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        // Q03 phase 2: exact labels reach the provider unmodified — NULL
        // stays a null pointer, raw bytes go through verbatim — and the
        // provider's accept/refuse propagates. Legacy text blank-pads
        // exactly as before (W1-L11-12: the shared types helper is the
        // single padding impl).
        let mut label_buf = [0u8; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN];
        let label_ptr = match label.exact {
            Some(ExactTokenLabel::Null) => std::ptr::null_mut(),
            Some(ExactTokenLabel::Bytes(bytes)) => {
                label_buf = bytes;
                label_buf.as_mut_ptr()
            }
            None => {
                pkcs11_proxy_ng_types::space_pad_into(&mut label_buf, label.text);
                label_buf.as_mut_ptr()
            }
        };
        let (pin_ptr, pin_len) = match so_pin {
            Some(p) => (p.as_ptr() as *mut _, Self::ulong_len(p.len())?),
            None => (std::ptr::null_mut(), 0),
        };
        let h_slot = Self::slot_id(slot_id)?;
        Self::call_unit(&admission, unsafe { (*self.func_list).C_InitToken }, |function| unsafe {
            function(h_slot, pin_ptr, pin_len, label_ptr)
        })
    }

    pub(super) fn ffi_init_pin(
        &self,
        session: CkSessionHandle,
        pin: Option<&[u8]>,
    ) -> CkResult<()> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let (pin_ptr, pin_len) = match pin {
            Some(p) => (p.as_ptr() as *mut _, Self::ulong_len(p.len())?),
            None => (std::ptr::null_mut(), 0),
        };
        let h_session = Self::session_handle(session)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        Self::call_unit(&admission, unsafe { (*self.func_list).C_InitPIN }, |function| unsafe {
            function(h_session, pin_ptr, pin_len)
        })
    }

    pub(super) fn ffi_set_pin(
        &self,
        session: CkSessionHandle,
        old_pin: Option<&[u8]>,
        new_pin: Option<&[u8]>,
    ) -> CkResult<()> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let (old_ptr, old_len) = match old_pin {
            Some(p) => (p.as_ptr() as *mut _, Self::ulong_len(p.len())?),
            None => (std::ptr::null_mut(), 0),
        };
        let (new_ptr, new_len) = match new_pin {
            Some(p) => (p.as_ptr() as *mut _, Self::ulong_len(p.len())?),
            None => (std::ptr::null_mut(), 0),
        };
        let h_session = Self::session_handle(session)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        Self::call_unit(&admission, unsafe { (*self.func_list).C_SetPIN }, |function| unsafe {
            function(h_session, old_ptr, old_len, new_ptr, new_len)
        })
    }

    pub(super) fn ffi_open_session(
        &self,
        slot_id: CkSlotId,
        flags: CkSessionFlags,
    ) -> CkResult<CkSessionHandle> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let h_slot = Self::slot_id(slot_id)?;
        // Hook-gated native-entry log (Q01 loaded oracle; compiled out
        // of normal builds): entry order/counts, not completion.
        #[cfg(feature = "native-owner-test-hooks")]
        crate::test_hooks::record_native_session_event(
            crate::test_hooks::NativeSessionEvent::OpenSession { slot: slot_id.0 },
        );
        // Q05: checked narrowing — an unrepresentable flags word fails
        // loudly here, never truncates into `C_OpenSession` on a narrow
        // host (same doctrine as `ffi_session_cancel`).
        let wire_flags = flags.0;
        let flags = narrow_wire_ulong(wire_flags)?;
        let handle = Self::call_session_output(
            &admission,
            unsafe { (*self.func_list).C_OpenSession },
            |function, handle| unsafe {
                function(h_slot, flags, std::ptr::null_mut(), None, handle)
            },
        )?;
        // Record the session->slot binding so that `C_CloseAllSessions` knows
        // which sessions to forget.
        self.session_fences.begin_session(handle, || {
            self.forget_session(handle);
            self.remember_session_slot(handle, slot_id);
            self.remember_async_session(handle, wire_flags);
        });
        self.lifecycle.note_session_opened();
        Ok(handle)
    }

    /// Drop the retained mechanisms and the slot of a session that is gone.
    fn forget_session(&self, session: CkSessionHandle) {
        self.drop_mech_cache_session(session);
        self.forget_session_slot(session);
    }

    pub(super) fn ffi_close_session(&self, session: CkSessionHandle) -> CkResult<()> {
        // Session-fenced close (TF01b/I4): ordinary admission plus close
        // ownership of S's fence, excluding in-flight ops on S across the
        // native close and the settlement (cache eviction) below.
        let admission = self.lifecycle_domain.admit_ordinary()?;
        // Enter with owners live: retire the family's retained graphs and the
        // slot mapping only after the native close proves terminal cleanup
        // (C3M.4). A failed close — or a pre-entry refusal below — keeps the
        // session's owners, marker and mapping so the still-owned incarnation
        // remains usable; the open count likewise stays high (fail-closed
        // toward slot poisoning on Drop).
        let h_session = Self::session_handle(session)?;
        // Nothing fallible between fence entry and settlement: both outcome
        // arms settle the fence explicitly (commit on success, reopen on
        // failure — including `FUNCTION_NOT_SUPPORTED` for a missing entry
        // point, which likewise proves nothing about the session).
        let close_fence = self.session_fences.enter_write(&admission, session)?;
        // Hook-gated fault injection (TO26b group 3; compiled out of
        // normal builds): an armed injector fails this close WITHOUT
        // native entry, settling the fence exactly like a native close
        // failure (reopen — owners, marker and mapping kept, session
        // remains usable). FUNCTION_FAILED is the codebase's transient
        // close failure (server keeps the mapping for retry; the shim
        // keeps authoritative state), mirroring the mock's
        // `inject_close_error` precedent. One-shot; the control plane
        // arms it per close.
        #[cfg(feature = "native-owner-test-hooks")]
        if crate::test_hooks::take_fail_next_close() {
            self.session_fences.reopen(&close_fence);
            return Err(CkRv::FUNCTION_FAILED);
        }
        // Hook-gated native-entry log + one-shot entry wedge (Q01 loaded
        // oracle; compiled out of normal builds). The entry lands BEFORE
        // the wedge sleep, so cancellation tests observe in-flight
        // status; injected failures above never reach this point (no
        // native entry, no event).
        #[cfg(feature = "native-owner-test-hooks")]
        crate::test_hooks::record_native_session_event(
            crate::test_hooks::NativeSessionEvent::CloseSession { session: session.0 },
        );
        #[cfg(feature = "native-owner-test-hooks")]
        if let Some(delay) = crate::test_hooks::take_native_close_delay() {
            std::thread::sleep(delay);
        }
        // Lifetime lock across the native close + owned-entry
        // removal (fence write already entered; lifetime is the leaf).
        // The guard drops before fence/mech settlement below, which
        // takes no part in the lifetime ordering.
        let mut lifetimes = self.object_lifetimes.lock_entries();
        let outcome = Self::call_unit(
            &admission,
            unsafe { (*self.func_list).C_CloseSession },
            |function| unsafe { function(h_session) },
        );
        if outcome.is_ok() {
            super::object_lifetime::ObjectLifetimeTable::drop_session_in(&mut lifetimes, session);
        }
        drop(lifetimes);
        // Hook-gated completion log (Q01 loaded oracle): the native
        // call returned (either outcome).
        #[cfg(feature = "native-owner-test-hooks")]
        crate::test_hooks::record_native_session_event(
            crate::test_hooks::NativeSessionEvent::CloseSessionCompleted { session: session.0 },
        );
        match outcome {
            Ok(()) => {
                self.session_fences
                    .commit_close_with(&close_fence, || self.forget_session(session));
                // Count only provider-confirmed closes.
                self.lifecycle.note_sessions_closed(1);
                Ok(())
            }
            Err(rv) => {
                self.session_fences.reopen(&close_fence);
                Err(rv)
            }
        }
    }

    pub(super) fn ffi_close_all_sessions(&self, slot_id: CkSlotId) -> CkResult<()> {
        // Session-fenced close-all (TF01b/I4): close ownership over every
        // known session on the slot in ascending handle order (enforced
        // inside `enter_write_all`), excluding their in-flight ops across
        // the one native call and the per-slot settlement below.
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let known: Vec<u64> = self
            .slot_sessions
            .get(&slot_id.0)
            .map(|sessions| sessions.iter().copied().collect())
            .unwrap_or_default();
        let known_open = known.len();
        // Keep all target-slot owners through the one native call and clear
        // only after CKR_OK (C3M.4). A failed close preserves target-slot
        // ownership/index, and other slots remain untouched either way.
        let h_slot = Self::slot_id(slot_id)?;
        // Nothing fallible between fence entry and settlement (see
        // `ffi_close_session`).
        let close_fences = self.session_fences.enter_write_all(&admission, &known);
        // Hook-gated native-entry log (Q01 loaded oracle; compiled out
        // of normal builds).
        #[cfg(feature = "native-owner-test-hooks")]
        crate::test_hooks::record_native_session_event(
            crate::test_hooks::NativeSessionEvent::CloseAllSessions { slot: slot_id.0 },
        );
        let mut lifetimes = self.object_lifetimes.lock_entries();
        let outcome = Self::call_unit(
            &admission,
            unsafe { (*self.func_list).C_CloseAllSessions },
            |function| unsafe { function(h_slot) },
        );
        if outcome.is_ok() {
            for handle in &known {
                super::object_lifetime::ObjectLifetimeTable::drop_session_in(
                    &mut lifetimes,
                    CkSessionHandle(*handle),
                );
            }
        }
        drop(lifetimes);
        match outcome {
            Ok(()) => {
                self.session_fences
                    .commit_close_all_with(&close_fences, |session| self.forget_session(session));
                self.lifecycle.note_sessions_closed(known_open);
                Ok(())
            }
            Err(rv) => {
                self.session_fences.reopen_all(&close_fences);
                Err(rv)
            }
        }
    }

    /// The live fence incarnation for `session` (P2-13), creating the
    /// fence entry when the session has not entered one yet so arming
    /// settlement before a mint captures the id that mint runs under.
    pub(super) fn ffi_session_incarnation(&self, session: CkSessionHandle) -> Option<u64> {
        Some(self.session_fences.incarnation_or_create(session))
    }

    pub(super) fn ffi_get_session_info(&self, session: CkSessionHandle) -> CkResult<CkSessionInfo> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let mut info = cryptoki_sys::CK_SESSION_INFO::default();
        let h_session = Self::session_handle(session)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        Self::call_unit(
            &admission,
            unsafe { (*self.func_list).C_GetSessionInfo },
            |function| unsafe { function(h_session, &mut info) },
        )?;
        Ok(session_info_from_ck(&info))
    }

    pub(super) fn ffi_login(
        &self,
        session: CkSessionHandle,
        user_type: CkUserType,
        pin: Option<&[u8]>,
    ) -> CkResult<()> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let (pin_ptr, pin_len) = match pin {
            Some(p) => (p.as_ptr() as *mut _, Self::ulong_len(p.len())?),
            None => (std::ptr::null_mut(), 0),
        };
        let h_session = Self::session_handle(session)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        // Hook-gated native-entry log (Q01 loaded oracle; compiled out
        // of normal builds).
        #[cfg(feature = "native-owner-test-hooks")]
        crate::test_hooks::record_native_session_event(
            crate::test_hooks::NativeSessionEvent::Login { session: session.0 },
        );
        Self::call_unit(&admission, unsafe { (*self.func_list).C_Login }, |function| unsafe {
            function(h_session, user_type as cryptoki_sys::CK_USER_TYPE, pin_ptr, pin_len)
        })
    }

    pub(super) fn ffi_logout(&self, session: CkSessionHandle) -> CkResult<()> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let h_session = Self::session_handle(session)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        // Hook-gated native-entry log (Q01 loaded oracle; compiled out
        // of normal builds).
        #[cfg(feature = "native-owner-test-hooks")]
        crate::test_hooks::record_native_session_event(
            crate::test_hooks::NativeSessionEvent::Logout { session: session.0 },
        );
        Self::call_unit(&admission, unsafe { (*self.func_list).C_Logout }, |function| unsafe {
            function(h_session)
        })
    }

    pub(super) fn ffi_get_function_status(&self, session: CkSessionHandle) -> CkResult<()> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let h_session = Self::session_handle(session)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        Self::call_unit(
            &admission,
            unsafe { (*self.func_list).C_GetFunctionStatus },
            |function| unsafe { function(h_session) },
        )
    }

    pub(super) fn ffi_cancel_function(&self, session: CkSessionHandle) -> CkResult<()> {
        let admission = self.lifecycle_domain.admit_ordinary()?;
        let h_session = Self::session_handle(session)?;
        let _session_fence = self.session_fences.enter(&admission, session)?;
        Self::call_unit(
            &admission,
            unsafe { (*self.func_list).C_CancelFunction },
            |function| unsafe { function(h_session) },
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::traits::Pkcs11Backend;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    unsafe extern "C" fn close_session_fails(
        _session: cryptoki_sys::CK_SESSION_HANDLE,
    ) -> cryptoki_sys::CK_RV {
        cryptoki_sys::CKR_FUNCTION_FAILED
    }

    unsafe extern "C" fn close_session_ok(
        _session: cryptoki_sys::CK_SESSION_HANDLE,
    ) -> cryptoki_sys::CK_RV {
        cryptoki_sys::CKR_OK
    }

    unsafe extern "C" fn close_all_sessions_fails(
        _slot: cryptoki_sys::CK_SLOT_ID,
    ) -> cryptoki_sys::CK_RV {
        cryptoki_sys::CKR_FUNCTION_FAILED
    }

    fn backend_with_close(
        close: cryptoki_sys::CK_C_CloseSession,
    ) -> (FfiBackend, Box<cryptoki_sys::CK_FUNCTION_LIST>) {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_CloseSession = close;
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        // Close tests exercise ordinary paths: establish post-Initialize state.
        backend.lifecycle_domain.open_for_tests();
        (backend, functions)
    }

    fn seed_sign_slot(backend: &FfiBackend, session: CkSessionHandle, slot: CkSlotId) {
        let mechanism = CkMechanism { mechanism_type: CkMechanismType::RSA_PKCS, params: None };
        let ffi_mechanism = super::super::ffi_conversion::mechanism_to_ffi(
            &super::super::ffi_conversion::validated_mechanism_for_tests(&mechanism),
        )
        .unwrap();
        backend.mech_cache.insert((session.0, OperationFamily::Sign), ffi_mechanism);
        backend.last_init_family.insert(session.0, OperationFamily::Sign);
        backend.remember_session_slot(session, slot);
    }

    #[cfg(feature = "native-owner-test-hooks")]
    static INJECTED_CLOSE_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    #[cfg(feature = "native-owner-test-hooks")]
    unsafe extern "C" fn close_session_counting_ok(
        _session: cryptoki_sys::CK_SESSION_HANDLE,
    ) -> cryptoki_sys::CK_RV {
        INJECTED_CLOSE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        cryptoki_sys::CKR_OK
    }

    /// TO26b group 3: the armed close injector fails WITHOUT native entry
    /// and settles like a native failure (owners kept); one-shot — the
    /// next close reaches native and succeeds. Hook builds only.
    #[test]
    #[cfg(feature = "native-owner-test-hooks")]
    fn hook_injected_close_failure_skips_native_and_keeps_owners() {
        use std::sync::atomic::Ordering;
        INJECTED_CLOSE_CALLS.store(0, Ordering::SeqCst);
        crate::test_hooks::set_fail_next_close(false);
        let (backend, _functions) = backend_with_close(Some(close_session_counting_ok));
        let session = CkSessionHandle(21);
        seed_sign_slot(&backend, session, CkSlotId(11));

        crate::test_hooks::set_fail_next_close(true);
        assert_eq!(backend.ffi_close_session(session).unwrap_err(), CkRv::FUNCTION_FAILED);
        assert_eq!(INJECTED_CLOSE_CALLS.load(Ordering::SeqCst), 0, "no native entry");
        assert!(backend.mech_cache.contains_key(&(session.0, OperationFamily::Sign)));
        assert_eq!(backend.session_slot_map.get(&session.0).as_deref(), Some(&11));

        assert!(backend.ffi_close_session(session).is_ok(), "one-shot: next close proceeds");
        assert_eq!(INJECTED_CLOSE_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_close_session_keeps_owners_live() {
        let (backend, _functions) = backend_with_close(Some(close_session_fails));
        let session = CkSessionHandle(21);
        seed_sign_slot(&backend, session, CkSlotId(11));

        assert_eq!(backend.ffi_close_session(session).unwrap_err(), CkRv::FUNCTION_FAILED);

        // No proven terminal cleanup: the failed close must not retire the
        // family's retained graph, the last-Init marker, or the slot mapping.
        assert!(backend.mech_cache.contains_key(&(session.0, OperationFamily::Sign)));
        assert_eq!(
            backend.last_init_family.get(&session.0).as_deref(),
            Some(&OperationFamily::Sign)
        );
        assert_eq!(backend.session_slot_map.get(&session.0).as_deref(), Some(&11));
    }

    #[cfg_attr(miri, ignore = "Miri cannot dlopen; covered natively")]
    #[test]
    fn native_owner_close_all_isolates_slots() {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_CloseAllSessions = Some(close_all_sessions_fails);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        // Close tests exercise ordinary paths: establish post-Initialize state.
        backend.lifecycle_domain.open_for_tests();
        let session = CkSessionHandle(23);
        seed_sign_slot(&backend, session, CkSlotId(11));
        // A bystander session on another slot proves isolation.
        let other = CkSessionHandle(24);
        seed_sign_slot(&backend, other, CkSlotId(22));

        assert_eq!(
            backend.ffi_close_all_sessions(CkSlotId(11)).unwrap_err(),
            CkRv::FUNCTION_FAILED
        );

        // No CKR_OK: target-slot owners, marker and mappings are preserved.
        assert!(backend.mech_cache.contains_key(&(session.0, OperationFamily::Sign)));
        assert_eq!(
            backend.last_init_family.get(&session.0).as_deref(),
            Some(&OperationFamily::Sign)
        );
        assert_eq!(backend.session_slot_map.get(&session.0).as_deref(), Some(&11));
        assert!(backend.slot_sessions.get(&11).is_some());
        // The other slot is untouched: its owner, marker and mappings stay whole.
        assert!(backend.mech_cache.contains_key(&(other.0, OperationFamily::Sign)));
        assert_eq!(backend.last_init_family.get(&other.0).as_deref(), Some(&OperationFamily::Sign));
        assert_eq!(backend.session_slot_map.get(&other.0).as_deref(), Some(&22));
        assert!(backend.slot_sessions.get(&22).is_some());
    }

    #[test]
    fn successful_close_all_forgets_only_that_slots_sessions() {
        unsafe extern "C" fn close_all_ok(_slot: cryptoki_sys::CK_SLOT_ID) -> cryptoki_sys::CK_RV {
            cryptoki_sys::CKR_OK
        }
        let (backend, mut functions) = backend_with_close(Some(close_session_ok));
        functions.C_CloseAllSessions = Some(close_all_ok);
        for (session, slot) in [(7, 11), (8, 11), (9, 22)] {
            seed_sign_slot(&backend, CkSessionHandle(session), CkSlotId(slot));
        }

        backend.ffi_close_all_sessions(CkSlotId(11)).unwrap();

        for (session, known) in [(7, false), (8, false), (9, true)] {
            let owner = (session, OperationFamily::Sign);
            assert_eq!(backend.mech_cache.contains_key(&owner), known);
            assert_eq!(backend.last_init_family.contains_key(&session), known);
            assert_eq!(backend.session_slot_map.contains_key(&session), known);
        }
        assert!(backend.slot_sessions.get(&11).is_none());
        assert!(backend.slot_sessions.get(&22).is_some());
    }

    /// The provider has closed a session and given its number to a new one, which
    /// another thread uses before the first close has returned.
    #[test]
    fn close_spares_a_new_session_with_the_same_number() {
        static GATE: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);
        unsafe extern "C" fn close_then_wait(
            _session: cryptoki_sys::CK_SESSION_HANDLE,
        ) -> cryptoki_sys::CK_RV {
            let (freed, go_on) = GATE.lock().unwrap().take().unwrap();
            freed.send(()).unwrap();
            let _ = go_on.recv_timeout(Duration::from_secs(10));
            cryptoki_sys::CKR_OK
        }
        unsafe extern "C" fn close_all_then_wait(
            _slot: cryptoki_sys::CK_SLOT_ID,
        ) -> cryptoki_sys::CK_RV {
            unsafe { close_then_wait(7) }
        }
        unsafe extern "C" fn open_seven(
            _slot: cryptoki_sys::CK_SLOT_ID,
            _flags: cryptoki_sys::CK_FLAGS,
            _application: cryptoki_sys::CK_VOID_PTR,
            _notify: cryptoki_sys::CK_NOTIFY,
            session: cryptoki_sys::CK_SESSION_HANDLE_PTR,
        ) -> cryptoki_sys::CK_RV {
            unsafe { *session = 7 };
            cryptoki_sys::CKR_OK
        }
        unsafe extern "C" fn init_ok(
            _session: cryptoki_sys::CK_SESSION_HANDLE,
            _mechanism: *mut cryptoki_sys::CK_MECHANISM,
            _key: cryptoki_sys::CK_OBJECT_HANDLE,
        ) -> cryptoki_sys::CK_RV {
            cryptoki_sys::CKR_OK
        }
        let mechanism = super::super::ffi_conversion::validated_mechanism_for_tests(&CkMechanism {
            mechanism_type: CkMechanismType::RSA_PKCS,
            params: None,
        });
        let slot = CkSlotId(11);
        let flags = CkSessionFlags::SERIAL_SESSION;
        for close_all in [false, true] {
            let (backend, mut functions) = backend_with_close(Some(close_then_wait));
            functions.C_CloseAllSessions = Some(close_all_then_wait);
            functions.C_OpenSession = Some(open_seven);
            functions.C_SignInit = Some(init_ok);
            let old = backend.open_session(slot, flags).unwrap();
            let (freed_tx, freed) = mpsc::channel();
            let (go_on, go_on_rx) = mpsc::channel();
            *GATE.lock().unwrap() = Some((freed_tx, go_on_rx));
            let (new, used) = std::thread::scope(|scope| {
                let close = scope.spawn(|| match close_all {
                    false => backend.close_session(old),
                    true => backend.close_all_sessions(slot),
                });
                freed.recv().unwrap();
                let new = backend.open_session(slot, flags).unwrap();
                let used = backend.sign_init(new, &mechanism, CkObjectHandle(1)).map(drop);
                go_on.send(()).unwrap();
                close.join().unwrap().unwrap();
                (new, used)
            });
            assert_eq!(new, old, "setup: number reused");
            assert_eq!(used, Ok(()), "close_all={close_all}: first call on the new session");
            assert!(
                backend.mech_cache.contains_key(&(new.0, OperationFamily::Sign)),
                "close_all={close_all}: the provider may still read the mechanism parameters"
            );
            assert_eq!(backend.session_slot_map.get(&new.0).as_deref(), Some(&slot.0));
        }
    }

    #[test]
    fn successful_close_session_retires_owners() {
        let (backend, _functions) = backend_with_close(Some(close_session_ok));
        let session = CkSessionHandle(22);
        seed_sign_slot(&backend, session, CkSlotId(11));

        backend.ffi_close_session(session).unwrap();

        // Proven terminal cleanup: every family slot, the marker and the
        // slot mapping for the closed session are gone.
        assert!(backend.mech_cache.is_empty());
        assert!(backend.last_init_family.get(&session.0).is_none());
        assert!(backend.session_slot_map.get(&session.0).is_none());
    }

    unsafe extern "C" fn token_info_ok(
        _slot: cryptoki_sys::CK_SLOT_ID,
        info: cryptoki_sys::CK_TOKEN_INFO_PTR,
    ) -> cryptoki_sys::CK_RV {
        if !info.is_null() {
            unsafe { *info = cryptoki_sys::CK_TOKEN_INFO::default() };
        }
        cryptoki_sys::CKR_OK
    }

    unsafe extern "C" fn get_info_ok(info: cryptoki_sys::CK_INFO_PTR) -> cryptoki_sys::CK_RV {
        if !info.is_null() {
            unsafe { *info = cryptoki_sys::CK_INFO::default() };
        }
        cryptoki_sys::CKR_OK
    }

    fn backend_with_info_stubs() -> (FfiBackend, Box<cryptoki_sys::CK_FUNCTION_LIST>) {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_GetTokenInfo = Some(token_info_ok);
        functions.C_GetInfo = Some(get_info_ok);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        (backend, functions)
    }

    #[test]
    fn token_info_denied_before_lifecycle_open() {
        // TF01a `call_unit` ordinary proof: no admission before Initialize.
        let (backend, _functions) = backend_with_info_stubs();
        assert_eq!(
            backend.ffi_get_token_info(CkSlotId(11)).unwrap_err(),
            CkRv::CRYPTOKI_NOT_INITIALIZED
        );
    }

    #[test]
    fn token_info_admitted_after_lifecycle_open() {
        // Control: the same call reaches the stub once the domain is open.
        let (backend, _functions) = backend_with_info_stubs();
        backend.lifecycle_domain.open_for_tests();
        backend.ffi_get_token_info(CkSlotId(11)).unwrap();
    }

    unsafe extern "C" fn open_session_ok(
        _slot: cryptoki_sys::CK_SLOT_ID,
        _flags: cryptoki_sys::CK_FLAGS,
        _application: cryptoki_sys::CK_VOID_PTR,
        _notify: cryptoki_sys::CK_NOTIFY,
        session: *mut cryptoki_sys::CK_SESSION_HANDLE,
    ) -> cryptoki_sys::CK_RV {
        if !session.is_null() {
            unsafe { *session = 41 };
        }
        cryptoki_sys::CKR_OK
    }

    fn backend_with_open_session() -> (FfiBackend, Box<cryptoki_sys::CK_FUNCTION_LIST>) {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_OpenSession = Some(open_session_ok);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        (backend, functions)
    }

    #[test]
    fn open_session_denied_before_lifecycle_open() {
        // TF01b `call_session_output` ordinary proof: no admission pre-Init.
        let (backend, _functions) = backend_with_open_session();
        assert_eq!(
            backend.ffi_open_session(CkSlotId(11), CkSessionFlags::SERIAL_SESSION).unwrap_err(),
            CkRv::CRYPTOKI_NOT_INITIALIZED
        );
    }

    // Q05: CK_ULONG32 native-call recorder for `C_OpenSession` — counts
    // native entries and captures each flags word the provider observed,
    // so truncation and refusal stay distinguishable on narrow hosts.
    static OPEN_SESSION_PROVIDER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static OPEN_SESSION_OBSERVED_FLAGS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    // The open-session counter is process-wide while tests run on
    // parallel threads: every test asserting absolute counts holds this
    // lock from reset through final read (repo-wide TEST_LOCK
    // convention).
    static OPEN_SESSION_TEST_LOCK: Mutex<()> = Mutex::new(());

    unsafe extern "C" fn open_session_counted(
        _slot: cryptoki_sys::CK_SLOT_ID,
        flags: cryptoki_sys::CK_FLAGS,
        _application: cryptoki_sys::CK_VOID_PTR,
        _notify: cryptoki_sys::CK_NOTIFY,
        session: *mut cryptoki_sys::CK_SESSION_HANDLE,
    ) -> cryptoki_sys::CK_RV {
        OPEN_SESSION_PROVIDER_CALLS.fetch_add(1, Ordering::SeqCst);
        OPEN_SESSION_OBSERVED_FLAGS.lock().unwrap().push(flags as u64);
        if !session.is_null() {
            unsafe { *session = 41 };
        }
        cryptoki_sys::CKR_OK
    }

    fn backend_with_counted_open_session() -> (FfiBackend, Box<cryptoki_sys::CK_FUNCTION_LIST>) {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_OpenSession = Some(open_session_counted);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        (backend, functions)
    }

    /// Q05 direct leg: a flags word whose low bits are valid but whose
    /// value exceeds CK_ULONG32 must be refused with zero native entry
    /// on a narrow host — never truncated to a valid-looking value.
    #[test]
    fn open_session_flags_wider_than_native_are_rejected_before_provider_call() {
        let _lock = OPEN_SESSION_TEST_LOCK.lock().unwrap();
        OPEN_SESSION_PROVIDER_CALLS.store(0, Ordering::SeqCst);
        OPEN_SESSION_OBSERVED_FLAGS.lock().unwrap().clear();
        let (backend, _functions) = backend_with_counted_open_session();
        backend.lifecycle_domain.open_for_tests();
        // 2^32 | RW | SERIAL: valid low bits plus an unrepresentable
        // high bit (truncation would execute it as plain RW|SERIAL).
        let wide =
            (u32::MAX as u64 + 1) | CkSessionFlags::RW_SESSION.0 | CkSessionFlags::SERIAL_SESSION.0;

        let result = backend.ffi_open_session(CkSlotId(11), CkSessionFlags(wide));

        if std::mem::size_of::<cryptoki_sys::CK_ULONG>() == 4 {
            assert_eq!(result, Err(CkRv::FUNCTION_FAILED), "RV must refuse loudly");
            assert_eq!(
                OPEN_SESSION_PROVIDER_CALLS.load(Ordering::SeqCst),
                0,
                "narrow host: zero native entry"
            );
            assert!(OPEN_SESSION_OBSERVED_FLAGS.lock().unwrap().is_empty());
        } else {
            assert_eq!(result.unwrap(), CkSessionHandle(41), "wide host passes through");
            assert_eq!(OPEN_SESSION_PROVIDER_CALLS.load(Ordering::SeqCst), 1);
            assert_eq!(*OPEN_SESSION_OBSERVED_FLAGS.lock().unwrap(), vec![wide]);
        }
    }

    /// Q05 direct leg: in-range boundary values cross unchanged on every
    /// width, including u32::MAX (all low bits set, fits narrow hosts).
    #[test]
    fn open_session_flags_at_native_boundary_arrive_unchanged() {
        let _lock = OPEN_SESSION_TEST_LOCK.lock().unwrap();
        OPEN_SESSION_PROVIDER_CALLS.store(0, Ordering::SeqCst);
        OPEN_SESSION_OBSERVED_FLAGS.lock().unwrap().clear();
        let (backend, _functions) = backend_with_counted_open_session();
        backend.lifecycle_domain.open_for_tests();
        let boundary = [
            0u64,
            (CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION).0,
            u32::MAX as u64,
        ];

        for flags in boundary {
            let result = backend.ffi_open_session(CkSlotId(11), CkSessionFlags(flags));
            assert_eq!(result.unwrap(), CkSessionHandle(41), "flags {flags:#x} must succeed");
        }

        assert_eq!(
            OPEN_SESSION_PROVIDER_CALLS.load(Ordering::SeqCst),
            3,
            "one native call per open"
        );
        assert_eq!(
            *OPEN_SESSION_OBSERVED_FLAGS.lock().unwrap(),
            boundary,
            "flags words must arrive unchanged"
        );
    }

    /// Q05 remote-entry leg: the daemon dispatches through `dyn
    /// Pkcs11Backend` after proto decode (the server forwards
    /// `req.flags` losslessly as u64); the narrow backend behind that
    /// dispatch must refuse the same unrepresentable word with zero
    /// native entry.
    #[test]
    fn trait_open_session_rejects_unrepresentable_flags_before_provider_call() {
        let _lock = OPEN_SESSION_TEST_LOCK.lock().unwrap();
        OPEN_SESSION_PROVIDER_CALLS.store(0, Ordering::SeqCst);
        OPEN_SESSION_OBSERVED_FLAGS.lock().unwrap().clear();
        let (backend, _functions) = backend_with_counted_open_session();
        backend.lifecycle_domain.open_for_tests();
        let backend: std::sync::Arc<dyn Pkcs11Backend> = std::sync::Arc::new(backend);
        let wide = (u32::MAX as u64 + 1) | CkSessionFlags::SERIAL_SESSION.0;

        let result = backend.open_session(CkSlotId(11), CkSessionFlags(wide));

        if std::mem::size_of::<cryptoki_sys::CK_ULONG>() == 4 {
            assert_eq!(result, Err(CkRv::FUNCTION_FAILED), "RV must refuse loudly");
            assert_eq!(
                OPEN_SESSION_PROVIDER_CALLS.load(Ordering::SeqCst),
                0,
                "narrow host: zero native entry"
            );
        } else {
            assert_eq!(result.unwrap(), CkSessionHandle(41), "wide host passes through");
            assert_eq!(OPEN_SESSION_PROVIDER_CALLS.load(Ordering::SeqCst), 1);
        }
    }

    unsafe extern "C" fn slot_list_ok(
        _token_present: cryptoki_sys::CK_BBOOL,
        slots: *mut cryptoki_sys::CK_SLOT_ID,
        count: *mut cryptoki_sys::CK_ULONG,
    ) -> cryptoki_sys::CK_RV {
        if count.is_null() {
            return cryptoki_sys::CKR_ARGUMENTS_BAD;
        }
        if slots.is_null() {
            unsafe { *count = 2 };
            return cryptoki_sys::CKR_OK;
        }
        let n = unsafe { *count }.min(2) as usize;
        unsafe { std::ptr::copy_nonoverlapping([3, 5].as_ptr(), slots, n) };
        unsafe { *count = n as cryptoki_sys::CK_ULONG };
        cryptoki_sys::CKR_OK
    }

    fn backend_with_slot_list() -> (FfiBackend, Box<cryptoki_sys::CK_FUNCTION_LIST>) {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_GetSlotList = Some(slot_list_ok);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        (backend, functions)
    }

    #[test]
    fn slot_list_denied_before_lifecycle_open() {
        // TF01b `call_array` ordinary proof: no admission pre-Init.
        let (backend, _functions) = backend_with_slot_list();
        assert_eq!(backend.ffi_get_slot_list(false).unwrap_err(), CkRv::CRYPTOKI_NOT_INITIALIZED);
    }

    #[test]
    fn slot_list_admitted_after_lifecycle_open() {
        // Control: the same call reaches the stub once the domain is open.
        let (backend, _functions) = backend_with_slot_list();
        backend.lifecycle_domain.open_for_tests();
        assert_eq!(backend.ffi_get_slot_list(false).unwrap(), vec![CkSlotId(3), CkSlotId(5)]);
    }

    // Blocked-stub exclusion shape (`call_array` family): a parked ordinary
    // call blocks control settlement until release.
    static SLOT_PARK_GATE: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);

    unsafe extern "C" fn slot_list_parkable(
        _token_present: cryptoki_sys::CK_BBOOL,
        slots: *mut cryptoki_sys::CK_SLOT_ID,
        count: *mut cryptoki_sys::CK_ULONG,
    ) -> cryptoki_sys::CK_RV {
        if count.is_null() {
            return cryptoki_sys::CKR_ARGUMENTS_BAD;
        }
        if slots.is_null() {
            unsafe { *count = 1 };
            return cryptoki_sys::CKR_OK;
        }
        let gate = SLOT_PARK_GATE.lock().unwrap().take();
        match gate {
            Some((entered, release)) => {
                let _ = entered.send(());
                match release.recv_timeout(Duration::from_secs(10)) {
                    Ok(()) => {
                        unsafe { *slots = 9 };
                        unsafe { *count = 1 };
                        cryptoki_sys::CKR_OK
                    }
                    // Test bug (release never came): fail loudly, never hang.
                    Err(_) => cryptoki_sys::CKR_FUNCTION_FAILED,
                }
            }
            None => cryptoki_sys::CKR_FUNCTION_FAILED,
        }
    }

    #[test]
    fn parked_slot_list_blocks_control_until_release() {
        let (backend, _functions) = backend_with_slot_list();
        backend.lifecycle_domain.open_for_tests();
        unsafe { (*backend.func_list).C_GetSlotList = Some(slot_list_parkable) };
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *SLOT_PARK_GATE.lock().unwrap() = Some((entered_tx, release_rx));
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| backend.ffi_get_slot_list(false));
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("worker parks inside the stub holding its guard");
            scope.spawn(|| {
                let ticket = backend.lifecycle_domain.begin_initialize().expect("control proceeds");
                done_tx.send(()).expect("report control settlement");
                backend.lifecycle_domain.abandon_initialize(ticket);
            });
            assert!(
                done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "control must not settle while an ordinary call is parked"
            );
            release_tx.send(()).expect("release the parked stub");
            done_rx.recv_timeout(Duration::from_secs(5)).expect("control proceeds after release");
            worker.join().expect("worker joins").expect("parked call succeeds");
        });
    }

    #[test]
    fn open_session_admitted_after_lifecycle_open() {
        // Control: the same call reaches the stub once the domain is open.
        let (backend, _functions) = backend_with_open_session();
        backend.lifecycle_domain.open_for_tests();
        assert_eq!(
            backend.ffi_open_session(CkSlotId(11), CkSessionFlags::SERIAL_SESSION).unwrap(),
            CkSessionHandle(41)
        );
    }

    #[test]
    fn get_info_reaches_provider_before_lifecycle_open() {
        // TF01a control-split proof: stateless probe queries ride the
        // unguarded control choke, so they need no admission.
        let (backend, _functions) = backend_with_info_stubs();
        backend.ffi_get_info().unwrap();
    }

    // Blocked-stub exclusion shape (`call_unit` family): mirrors the
    // `call_bytes` proof — a parked ordinary call blocks control
    // settlement until release.
    static TOKEN_PARK_GATE: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> =
        Mutex::new(None);

    unsafe extern "C" fn token_info_parkable(
        _slot: cryptoki_sys::CK_SLOT_ID,
        info: cryptoki_sys::CK_TOKEN_INFO_PTR,
    ) -> cryptoki_sys::CK_RV {
        let gate = TOKEN_PARK_GATE.lock().unwrap().take();
        match gate {
            Some((entered, release)) => {
                let _ = entered.send(());
                match release.recv_timeout(Duration::from_secs(10)) {
                    Ok(()) => {
                        if !info.is_null() {
                            unsafe { *info = cryptoki_sys::CK_TOKEN_INFO::default() };
                        }
                        cryptoki_sys::CKR_OK
                    }
                    // Test bug (release never came): fail loudly, never hang.
                    Err(_) => cryptoki_sys::CKR_FUNCTION_FAILED,
                }
            }
            None => cryptoki_sys::CKR_FUNCTION_FAILED,
        }
    }

    // Session-fence integration (TF01b/I4): close-vs-op exclusion, fail-fast
    // entrants during a close, and reopen-after-failed-close.
    static FENCE_INFO_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static FENCE_CLOSE_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static FENCE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    unsafe extern "C" fn fence_session_info_ok(
        _session: cryptoki_sys::CK_SESSION_HANDLE,
        info: cryptoki_sys::CK_SESSION_INFO_PTR,
    ) -> cryptoki_sys::CK_RV {
        FENCE_INFO_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if !info.is_null() {
            unsafe { *info = cryptoki_sys::CK_SESSION_INFO::default() };
        }
        cryptoki_sys::CKR_OK
    }

    unsafe extern "C" fn fence_close_ok(
        _session: cryptoki_sys::CK_SESSION_HANDLE,
    ) -> cryptoki_sys::CK_RV {
        FENCE_CLOSE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        cryptoki_sys::CKR_OK
    }

    fn backend_with_fence_stubs() -> (FfiBackend, Box<cryptoki_sys::CK_FUNCTION_LIST>) {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_GetSessionInfo = Some(fence_session_info_ok);
        functions.C_CloseSession = Some(fence_close_ok);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        backend.lifecycle_domain.open_for_tests();
        (backend, functions)
    }

    static FENCE_INFO_PARK_GATE: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> =
        Mutex::new(None);

    unsafe extern "C" fn fence_session_info_parkable(
        _session: cryptoki_sys::CK_SESSION_HANDLE,
        info: cryptoki_sys::CK_SESSION_INFO_PTR,
    ) -> cryptoki_sys::CK_RV {
        FENCE_INFO_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let gate = FENCE_INFO_PARK_GATE.lock().unwrap().take();
        match gate {
            Some((entered, release)) => {
                let _ = entered.send(());
                match release.recv_timeout(Duration::from_secs(10)) {
                    Ok(()) => {
                        if !info.is_null() {
                            unsafe { *info = cryptoki_sys::CK_SESSION_INFO::default() };
                        }
                        cryptoki_sys::CKR_OK
                    }
                    // Test bug (release never came): fail loudly, never hang.
                    Err(_) => cryptoki_sys::CKR_FUNCTION_FAILED,
                }
            }
            None => cryptoki_sys::CKR_FUNCTION_FAILED,
        }
    }

    static FENCE_CLOSE_PARK_GATE: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> =
        Mutex::new(None);

    unsafe extern "C" fn fence_close_parkable(
        _session: cryptoki_sys::CK_SESSION_HANDLE,
    ) -> cryptoki_sys::CK_RV {
        FENCE_CLOSE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let gate = FENCE_CLOSE_PARK_GATE.lock().unwrap().take();
        match gate {
            Some((entered, release)) => {
                let _ = entered.send(());
                match release.recv_timeout(Duration::from_secs(10)) {
                    Ok(()) => cryptoki_sys::CKR_OK,
                    // Test bug (release never came): fail loudly, never hang.
                    Err(_) => cryptoki_sys::CKR_FUNCTION_FAILED,
                }
            }
            None => cryptoki_sys::CKR_FUNCTION_FAILED,
        }
    }

    #[test]
    fn parked_session_op_blocks_close_until_release() {
        // I4 close-vs-op exclusion: a parked op on S holds S's fence, so
        // close(S) cannot settle until release; it proceeds after.
        let _serial = FENCE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (backend, _functions) = backend_with_fence_stubs();
        unsafe { (*backend.func_list).C_GetSessionInfo = Some(fence_session_info_parkable) };
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *FENCE_INFO_PARK_GATE.lock().unwrap() = Some((entered_tx, release_rx));
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| backend.ffi_get_session_info(CkSessionHandle(7)));
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("worker parks inside the stub holding op + fence");
            scope.spawn(|| {
                done_tx
                    .send(backend.ffi_close_session(CkSessionHandle(7)))
                    .expect("report close outcome");
            });
            assert!(
                done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "close must not settle while an op on the session is parked"
            );
            release_tx.send(()).expect("release the parked op");
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("close proceeds after release")
                .expect("close succeeds");
            worker.join().expect("worker joins").expect("parked op succeeds");
        });
    }

    #[test]
    fn op_during_close_fails_fast_without_native_entry() {
        // I4 fail-fast entrants: an op arriving while close(S) owns the fence
        // is refused without native entry; the close itself proceeds.
        let _serial = FENCE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        FENCE_INFO_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        let (backend, _functions) = backend_with_fence_stubs();
        unsafe { (*backend.func_list).C_CloseSession = Some(fence_close_parkable) };
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *FENCE_CLOSE_PARK_GATE.lock().unwrap() = Some((entered_tx, release_rx));
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                done_tx
                    .send(backend.ffi_close_session(CkSessionHandle(7)))
                    .expect("report close outcome");
            });
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("closer parks inside the close stub holding the fence");
            assert_eq!(
                backend.ffi_get_session_info(CkSessionHandle(7)).unwrap_err(),
                CkRv::SESSION_HANDLE_INVALID,
                "op during close fails fast"
            );
            assert_eq!(
                FENCE_INFO_CALLS.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "failed-fast op must not reach the provider"
            );
            release_tx.send(()).expect("release the parked close");
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("close proceeds after release")
                .expect("close succeeds");
        });
    }

    #[test]
    fn failed_close_reopens_session_usable() {
        // A failed close proves nothing: the fence reopens and the session
        // stays live and fenced.
        let _serial = FENCE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (backend, _functions) = backend_with_fence_stubs();
        unsafe { (*backend.func_list).C_CloseSession = Some(close_session_fails) };
        assert_eq!(
            backend.ffi_close_session(CkSessionHandle(7)).unwrap_err(),
            CkRv::FUNCTION_FAILED
        );
        backend
            .ffi_get_session_info(CkSessionHandle(7))
            .expect("session usable after failed close");
        // And a later close still goes through (fence healthy, entry live).
        unsafe { (*backend.func_list).C_CloseSession = Some(fence_close_ok) };
        backend.ffi_close_session(CkSessionHandle(7)).expect("close succeeds after reopen");
    }

    #[test]
    fn parked_token_info_blocks_control_until_release() {
        let (backend, _functions) = backend_with_info_stubs();
        backend.lifecycle_domain.open_for_tests();
        unsafe { (*backend.func_list).C_GetTokenInfo = Some(token_info_parkable) };
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *TOKEN_PARK_GATE.lock().unwrap() = Some((entered_tx, release_rx));
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| backend.ffi_get_token_info(CkSlotId(11)));
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("worker parks inside the stub holding its guard");
            scope.spawn(|| {
                let ticket = backend.lifecycle_domain.begin_initialize().expect("control proceeds");
                done_tx.send(()).expect("report control settlement");
                backend.lifecycle_domain.abandon_initialize(ticket);
            });
            assert!(
                done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "control must not settle while an ordinary call is parked"
            );
            release_tx.send(()).expect("release the parked stub");
            done_rx.recv_timeout(Duration::from_secs(5)).expect("control proceeds after release");
            worker.join().expect("worker joins").expect("parked call succeeds");
        });
    }

    /// Q03 phase 1 — counted native-label capture oracle.
    ///
    /// A recording `C_InitToken` stub (CHACHA20 capture pattern: stub +
    /// static `Mutex<Vec<..>>` + capture lock) pins the backend side of
    /// the label contract: for every valid label the backend makes
    /// exactly ONE native call carrying exactly the 32 blank-padded
    /// label bytes through a non-null pointer. The shim-side
    /// round-trip tests (`output_semantics::q03_*`) pin the other half
    /// (the trimmed label the backend receives); together they pin the
    /// full 32-byte path for valid input.
    static Q03_INIT_TOKEN_CAPTURE_LOCK: Mutex<()> = Mutex::new(());
    static Q03_INIT_TOKEN_CAPTURED: Mutex<Vec<Q03InitTokenCapture>> = Mutex::new(Vec::new());

    struct Q03InitTokenCapture {
        slot: cryptoki_sys::CK_SLOT_ID,
        pin_is_null: bool,
        pin_len: cryptoki_sys::CK_ULONG,
        label_is_null: bool,
        label_bytes: [u8; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN],
    }

    unsafe extern "C" fn q03_capturing_init_token(
        slot: cryptoki_sys::CK_SLOT_ID,
        pin: *mut cryptoki_sys::CK_UTF8CHAR,
        pin_len: cryptoki_sys::CK_ULONG,
        label: *mut cryptoki_sys::CK_UTF8CHAR,
    ) -> cryptoki_sys::CK_RV {
        let mut label_bytes = [0u8; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN];
        let label_is_null = label.is_null();
        if !label_is_null {
            label_bytes.copy_from_slice(unsafe {
                std::slice::from_raw_parts(
                    label as *const u8,
                    pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN,
                )
            });
        }
        Q03_INIT_TOKEN_CAPTURED.lock().unwrap().push(Q03InitTokenCapture {
            slot,
            pin_is_null: pin.is_null(),
            pin_len,
            label_is_null,
            label_bytes,
        });
        cryptoki_sys::CKR_OK
    }

    /// Spec padding, reimplemented locally so the oracle does not share
    /// code with the padding under test: `label[32]` is blank-padded
    /// with ASCII spaces.
    fn q03_blank_pad_32(label: &str) -> [u8; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN] {
        let bytes = label.as_bytes();
        assert!(bytes.len() <= pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN);
        let mut out = [b' '; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN];
        out[..bytes.len()].copy_from_slice(bytes);
        out
    }

    #[test]
    fn q03_ffi_init_token_emits_exactly_32_label_bytes_in_one_native_call() {
        let _guard = Q03_INIT_TOKEN_CAPTURE_LOCK.lock().unwrap();
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_InitToken = Some(q03_capturing_init_token);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        backend.lifecycle_domain.open_for_tests();
        for label in [
            "hello",
            "tökén-héllo",
            "0123456789abcdef0123456789abcdef",
            "A\t",
            "B\u{a0}",
            "",
            "C\0D",
        ] {
            Q03_INIT_TOKEN_CAPTURED.lock().unwrap().clear();
            backend
                .ffi_init_token(
                    CkSlotId(7),
                    Some(b"1234"),
                    pkcs11_proxy_ng_types::InitTokenLabel::text_only(label),
                )
                .expect("stub accepts the valid label");
            let captured = Q03_INIT_TOKEN_CAPTURED.lock().unwrap();
            assert_eq!(captured.len(), 1, "exactly one native call for {label:?}");
            assert_eq!(captured[0].slot, 7, "native call targets the slot for {label:?}");
            assert!(!captured[0].label_is_null, "native label pointer is non-null for {label:?}");
            assert_eq!(
                captured[0].label_bytes,
                q03_blank_pad_32(label),
                "native call carries the 32 blank-padded bytes for {label:?}"
            );
            // Finding 5: the ordinary (non-null) SO-PIN shape is pinned
            // too — non-null pointer, exact length — not just NULL.
            assert!(
                !captured[0].pin_is_null,
                "ordinary SO PIN stays a non-null pointer for {label:?}"
            );
            assert_eq!(captured[0].pin_len, 4, "ordinary SO PIN carries length 4 for {label:?}");
        }
        // A NULL SO PIN keeps its (NULL, 0) shape at the native boundary.
        Q03_INIT_TOKEN_CAPTURED.lock().unwrap().clear();
        backend
            .ffi_init_token(
                CkSlotId(7),
                None,
                pkcs11_proxy_ng_types::InitTokenLabel::text_only("hello"),
            )
            .expect("stub accepts a NULL SO PIN");
        let captured = Q03_INIT_TOKEN_CAPTURED.lock().unwrap();
        assert_eq!(captured.len(), 1, "exactly one native call for a NULL SO PIN");
        assert!(captured[0].pin_is_null, "NULL SO PIN stays a null pointer");
        assert_eq!(captured[0].pin_len, 0, "NULL SO PIN carries length 0");
    }

    /// Q03 phase 2: an exact NULL label reaches the native boundary as a
    /// null pointer — never rewritten to the empty label — in exactly
    /// one native call, with the ordinary SO-PIN shape intact.
    #[test]
    fn q03_ffi_init_token_exact_null_emits_null_pointer() {
        use pkcs11_proxy_ng_types::{ExactTokenLabel, InitTokenLabel};

        let _guard = Q03_INIT_TOKEN_CAPTURE_LOCK.lock().unwrap();
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_InitToken = Some(q03_capturing_init_token);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        backend.lifecycle_domain.open_for_tests();
        Q03_INIT_TOKEN_CAPTURED.lock().unwrap().clear();
        backend
            .ffi_init_token(
                CkSlotId(7),
                Some(b"1234"),
                InitTokenLabel { text: "", exact: Some(ExactTokenLabel::Null) },
            )
            .expect("stub records the NULL label call");
        let captured = Q03_INIT_TOKEN_CAPTURED.lock().unwrap();
        assert_eq!(captured.len(), 1, "exactly one native call for a NULL label");
        assert_eq!(captured[0].slot, 7, "native call targets the slot");
        assert!(captured[0].label_is_null, "NULL label stays a null pointer");
        assert!(!captured[0].pin_is_null, "ordinary SO PIN stays a non-null pointer");
        assert_eq!(captured[0].pin_len, 4, "ordinary SO PIN carries length 4");
    }

    /// Q03 phase 2: exact raw bytes — including invalid-encoding bytes —
    /// reach the native boundary verbatim through a non-null pointer,
    /// and the exact path for a valid label emits byte-identically to
    /// the legacy string path (interop invariant at the FFI boundary).
    #[test]
    fn q03_ffi_init_token_exact_bytes_emit_verbatim() {
        use pkcs11_proxy_ng_types::{ExactTokenLabel, InitTokenLabel};

        let _guard = Q03_INIT_TOKEN_CAPTURE_LOCK.lock().unwrap();
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        functions.C_InitToken = Some(q03_capturing_init_token);
        let backend = FfiBackend::test_backend_with_tables(functions.as_mut(), None, None);
        backend.lifecycle_domain.open_for_tests();
        // Invalid-encoding bytes go through unmodified — no U+FFFD.
        let mut invalid = [b' '; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN];
        invalid[..5].copy_from_slice(b"BAD\xff\xfe");
        Q03_INIT_TOKEN_CAPTURED.lock().unwrap().clear();
        backend
            .ffi_init_token(
                CkSlotId(7),
                Some(b"1234"),
                InitTokenLabel {
                    text: "BAD\u{fffd}",
                    exact: Some(ExactTokenLabel::Bytes(invalid)),
                },
            )
            .expect("stub records the invalid-encoding call");
        let captured = Q03_INIT_TOKEN_CAPTURED.lock().unwrap();
        assert_eq!(captured.len(), 1, "exactly one native call for invalid-encoding bytes");
        assert!(!captured[0].label_is_null, "exact bytes use a non-null pointer");
        assert_eq!(
            captured[0].label_bytes, invalid,
            "invalid-encoding bytes reach the provider verbatim"
        );
        drop(captured);
        // Valid label, both paths: byte-identical native bytes.
        let mut padded = [b' '; pkcs11_proxy_ng_types::PKCS11_TOKEN_LABEL_LEN];
        padded[..2].copy_from_slice(b"A\t");
        for label in [
            InitTokenLabel::text_only("A\t"),
            InitTokenLabel { text: "A\t", exact: Some(ExactTokenLabel::Bytes(padded)) },
        ] {
            Q03_INIT_TOKEN_CAPTURED.lock().unwrap().clear();
            backend
                .ffi_init_token(CkSlotId(7), Some(b"1234"), label)
                .expect("stub records the valid-label call");
            let captured = Q03_INIT_TOKEN_CAPTURED.lock().unwrap();
            assert_eq!(captured.len(), 1, "exactly one native call");
            assert_eq!(
                captured[0].label_bytes, padded,
                "string and exact paths emit identical native bytes for {label:?}"
            );
        }
    }
}
