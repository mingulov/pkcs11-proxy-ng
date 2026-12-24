//! Opt-in checks that make the message decryption mock behave like a provider:
//! it verifies the authentication tag and the order of the calls.

use super::*;
use std::collections::HashSet;

/// The tag that this mock writes when it encrypts a message.
pub const MOCK_MESSAGE_TAG_BYTE: u8 = crypto_ops::MOCK_GCM_TAG_BYTE;

/// Sessions with a begun message, or `None` while the checks are off.
pub(super) type StrictMessageDecrypt = Mutex<Option<HashSet<CkSessionHandle>>>;

impl MockBackend {
    /// Verify tags and call order in message decryption, and tags in
    /// authenticated unwrap. Off by default: the tests that only look at the
    /// transport use arbitrary tags. Turning it on or off forgets begun messages.
    pub fn set_strict_message_decrypt(&self, on: bool) {
        *self.strict_message_decrypt.lock().unwrap() = on.then(HashSet::new);
    }

    /// Whether the checks accept this parameter's tag.
    pub(super) fn message_tag_accepted(&self, parameter: Option<&MessageParameter>) -> bool {
        if self.strict_message_decrypt.lock().unwrap().is_none() {
            return true;
        }
        match parameter {
            Some(MessageParameter::GcmMessage(p)) => {
                p.tag.iter().all(|byte| *byte == MOCK_MESSAGE_TAG_BYTE)
            }
            _ => true,
        }
    }

    /// `C_DecryptMessageBegin` starts a message.
    pub(super) fn strict_decrypt_begin(&self, session: CkSessionHandle) -> CkResult<()> {
        let mut begun = self.strict_message_decrypt.lock().unwrap();
        let started = begun.as_mut().is_none_or(|begun| begun.insert(session));
        if started { Ok(()) } else { Err(CkRv::OPERATION_ACTIVE) }
    }

    /// `C_DecryptMessage` needs a session without a begun message, and
    /// `C_DecryptMessageNext` one with it.
    pub(super) fn strict_decrypt_order(
        &self,
        session: CkSessionHandle,
        needs_begun: bool,
    ) -> CkResult<()> {
        match self.strict_message_decrypt.lock().unwrap().as_ref() {
            Some(begun) if begun.contains(&session) != needs_begun => Err(if needs_begun {
                CkRv::OPERATION_NOT_INITIALIZED
            } else {
                CkRv::OPERATION_ACTIVE
            }),
            _ => Ok(()),
        }
    }

    /// Finish a message: verify the tag once the caller gets the last output.
    /// A provider that rejects the tag leaves the caller's length as it was.
    pub(super) fn strict_decrypt_finish(
        &self,
        session: CkSessionHandle,
        parameter: &MessageParameter,
        output: CkOutputBufferResult,
        spec: &CkOutputBufferSpec,
    ) -> CkOutputBufferResult {
        if output.ck_rv != CkRv::OK || output.value.is_none() {
            return output; // a size query or an error, the message goes on
        }
        let accepted = self.message_tag_accepted(Some(parameter));
        if let Some(begun) = self.strict_message_decrypt.lock().unwrap().as_mut() {
            begun.remove(&session);
        }
        if accepted {
            return output;
        }
        CkOutputBufferResult {
            ck_rv: CkRv::AEAD_DECRYPT_FAILED,
            returned_len: Some(spec.buffer_len),
            value: None,
        }
    }
}
