//! Saved operation state that only the daemon can read and change.
//!
//! Providers put their internal structures into the state, including addresses of
//! daemon memory and pointers to functions that they call after a restore. A client
//! that read them would learn where the daemon keeps things, and a client that changed
//! them could take the daemon over. So the state leaves the daemon encrypted and
//! authenticated. It can be restored only unchanged, by the client context that saved
//! it, on the token that it comes from, and until the daemon ends.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use pkcs11_proxy_ng_backend::Pkcs11Backend;
use pkcs11_proxy_ng_types::{
    CkOutputBufferResult, CkOutputBufferSpec, CkResult, CkRv, CkSessionHandle, SecretBytes,
};
use zeroize::Zeroizing;

use crate::server::context_manager::{ClientContextId, ContextManager};
use crate::server::handle_map::VirtualHandle;

const TAG_LEN: usize = 16;
/// How much longer the sealed state is than the state of the provider.
pub(super) const OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// A new key for every daemon process. `None` if the system has no random numbers.
static KEY: LazyLock<Option<LessSafeKey>> = LazyLock::new(|| {
    let mut key = Zeroizing::new([0u8; 32]);
    SystemRandom::new().fill(&mut *key).ok()?;
    UnboundKey::new(&AES_256_GCM, &*key).ok().map(LessSafeKey::new)
});

/// Who may restore a state, and on which token. Mechanism grants belong to a token, so a
/// state must not get past the grants of another one.
#[derive(Clone)]
pub(in crate::server::grpc_service) struct Owner(Vec<u8>);

impl Owner {
    /// `None` if the session is gone.
    pub(in crate::server::grpc_service) async fn of_session(
        contexts: &ContextManager,
        client: &ClientContextId,
        session: u64,
    ) -> Option<Self> {
        let slot = contexts.slot_for_session(client, VirtualHandle(session)).await?;
        Some(Self::new(client, slot.0.0))
    }

    pub(super) fn new(client: &ClientContextId, slot: u64) -> Self {
        Self([&slot.to_le_bytes(), client.0.as_bytes()].concat())
    }
}

fn key() -> CkResult<&'static LessSafeKey> {
    KEY.as_ref().ok_or(CkRv::FUNCTION_FAILED)
}

pub(super) fn seal(state: &SecretBytes, owner: &Owner) -> CkResult<SecretBytes> {
    // The key lives as long as this counter, so no nonce is used twice.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());

    let mut sealed = Zeroizing::new(Vec::with_capacity(state.len() + OVERHEAD));
    sealed.extend_from_slice(&nonce);
    state.expose(|raw| sealed.extend_from_slice(raw));
    let tag = key()?
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&owner.0),
            &mut sealed[NONCE_LEN..],
        )
        .map_err(|_| CkRv::FUNCTION_FAILED)?;
    sealed.extend_from_slice(tag.as_ref());
    Ok(sealed.into())
}

/// `CKR_SAVED_STATE_INVALID` unless `sealed` is an unchanged state of this owner.
pub(super) fn open(sealed: &[u8], owner: &Owner) -> CkResult<SecretBytes> {
    let (nonce, body) = sealed.split_first_chunk().ok_or(CkRv::SAVED_STATE_INVALID)?;
    let mut body = Zeroizing::new(body.to_vec());
    let state = key()?
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(&owner.0), &mut body)
        .map_err(|_| CkRv::SAVED_STATE_INVALID)?;
    Ok(SecretBytes::copy_from_slice(state))
}

/// `C_GetOperationState` with the lengths of the sealed state.
pub(in crate::server::grpc_service) fn get_exact(
    backend: &dyn Pkcs11Backend,
    session: CkSessionHandle,
    spec: &CkOutputBufferSpec,
    owner: &Owner,
) -> CkResult<CkOutputBufferResult> {
    if spec.length_pointer_null {
        let mut result = backend.get_operation_state_exact(session, spec)?;
        result.value = None;
        return Ok(result);
    }
    let room = spec.buffer_len.checked_sub(OVERHEAD as u64).filter(|_| spec.buffer_present);
    let native = CkOutputBufferSpec {
        buffer_present: room.is_some(),
        buffer_len: room.unwrap_or(0),
        length_pointer_null: false,
    };
    let mut result = backend.get_operation_state_exact(session, &native)?;
    // Not for CK_UNAVAILABLE_INFORMATION, which is the largest number.
    result.returned_len = result.returned_len.map(|len| len.saturating_add(OVERHEAD as u64));
    result.value = match result.value {
        Some(state) => Some(seal(&state, owner)?),
        None => None,
    };
    if spec.buffer_present && room.is_none() && result.ck_rv == CkRv::OK {
        result.ck_rv = CkRv::BUFFER_TOO_SMALL;
    }
    Ok(result)
}

/// The answer to a state that this daemon did not make for this client. A provider that
/// does not support saved state at all says so, as it would without the proxy.
pub(super) fn refusal(backend: &dyn Pkcs11Backend, session: CkSessionHandle) -> CkRv {
    let size_query =
        CkOutputBufferSpec { buffer_present: false, buffer_len: 0, length_pointer_null: false };
    let rv = match backend.get_operation_state_exact(session, &size_query) {
        Ok(result) => result.ck_rv,
        Err(rv) => rv,
    };
    if rv == CkRv::FUNCTION_NOT_SUPPORTED { rv } else { CkRv::SAVED_STATE_INVALID }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::grpc_service::mechanism_input::{
        daemon_validation_abis, validate_mechanism_transport,
    };
    use pkcs11_proxy_ng_backend::MockBackend;
    use pkcs11_proxy_ng_types::mechanism_registry::MechanismRegistry;
    use pkcs11_proxy_ng_types::shape_descriptors::Operation;
    use pkcs11_proxy_ng_types::{CkMechanism, CkMechanismType, CkSessionFlags, CkSlotId};

    fn owner(name: &str) -> Owner {
        Owner::new(&ClientContextId(name.into()), 1)
    }

    #[test]
    fn only_the_owner_can_open_an_unchanged_state() {
        let state = SecretBytes::new(b"state with a pointer".to_vec());
        let sealed = seal(&state, &owner("a")).unwrap();
        assert_eq!(sealed.len(), state.len() + OVERHEAD);
        let sealed = sealed.expose(<[u8]>::to_vec);
        assert!(!sealed.windows(7).any(|part| part == b"pointer"));
        assert_eq!(open(&sealed, &owner("a")), Ok(state.clone()));
        assert_eq!(open(&sealed, &owner("b")), Err(CkRv::SAVED_STATE_INVALID));
        let other_token = Owner::new(&ClientContextId("a".into()), 2);
        assert_eq!(open(&sealed, &other_token), Err(CkRv::SAVED_STATE_INVALID));
        for position in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[position] ^= 1;
            assert_eq!(open(&changed, &owner("a")), Err(CkRv::SAVED_STATE_INVALID));
            assert_eq!(open(&sealed[..position], &owner("a")), Err(CkRv::SAVED_STATE_INVALID));
        }
        let again = seal(&state, &owner("a")).unwrap().expose(<[u8]>::to_vec);
        assert_ne!(again, sealed, "no nonce is used twice");
    }

    #[test]
    fn the_client_sees_the_length_of_the_sealed_state() {
        let mock = MockBackend::new(vec![CkSlotId(1)], vec![CkMechanismType::SHA256]);
        mock.initialize().unwrap();
        let session = mock.open_session(CkSlotId(1), CkSessionFlags::default()).unwrap();
        let get = |buffer: Option<u64>| {
            let spec = CkOutputBufferSpec {
                buffer_present: buffer.is_some(),
                buffer_len: buffer.unwrap_or(0),
                length_pointer_null: false,
            };
            get_exact(&mock, session, &spec, &owner("a"))
        };
        assert_eq!(get(None), Err(CkRv::OPERATION_NOT_INITIALIZED));
        let sha256 = CkMechanism { mechanism_type: CkMechanismType::SHA256, params: None };
        let (native, width) = daemon_validation_abis();
        let sha256 = validate_mechanism_transport(
            &MechanismRegistry::load(None).unwrap(),
            &sha256,
            Operation::General,
            native,
            width,
        )
        .unwrap();
        mock.digest_init(session, &sha256).unwrap();
        let state = mock.get_operation_state(session).unwrap();
        let full = (state.len() + OVERHEAD) as u64;

        let query = get(None).unwrap();
        assert_eq!((query.ck_rv, query.returned_len, query.value), (CkRv::OK, Some(full), None));
        // Also when the buffer has no room for the additional bytes alone.
        for short in [0, 1, OVERHEAD as u64 - 1, OVERHEAD as u64, full - 1] {
            let result = get(Some(short)).unwrap();
            assert_eq!(result.ck_rv, CkRv::BUFFER_TOO_SMALL, "{short}");
            assert_eq!((result.returned_len, result.value), (Some(full), None), "{short}");
        }
        for enough in [full, full + 100] {
            let result = get(Some(enough)).unwrap();
            assert_eq!((result.ck_rv, result.returned_len), (CkRv::OK, Some(full)));
            let sealed = result.value.unwrap();
            assert_eq!(sealed.expose(|raw| open(raw, &owner("a"))), Ok(state.clone()));
        }
    }
}
