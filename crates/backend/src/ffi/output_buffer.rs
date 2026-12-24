//! Output buffers for the provider, with spare room behind the declared size.
//!
//! Some providers write past the end of an output buffer. openCryptoki writes up to
//! 8 bytes too many when it rejects a corrupted AES-KWP ciphertext. In the daemon
//! that would damage the heap that all clients share, so stray bytes land in the
//! spare room instead. The provider is always told the size that the client gave.

use pkcs11_proxy_ng_types::{CkResult, CkRv};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

/// More than the largest block that a provider produces at once: 1024 bytes for a
/// 8192-bit RSA key.
pub(super) const SPARE_BYTES: usize = 1024;

/// Content of the spare room. Stray zeros must be visible as well.
const UNTOUCHED: u8 = 0xA5;

/// An output buffer of `size` bytes. Wiped when dropped.
pub(super) struct OutputBuffer {
    bytes: Zeroizing<Vec<u8>>,
    size: usize,
}

impl OutputBuffer {
    pub(super) fn new(size: usize) -> CkResult<Self> {
        let total = size.checked_add(SPARE_BYTES).ok_or(CkRv::HOST_MEMORY)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(total).map_err(|_| CkRv::HOST_MEMORY)?;
        bytes.resize(size, 0);
        bytes.resize(total, UNTOUCHED);
        Ok(Self { bytes, size })
    }

    /// Never NULL, also for an empty buffer.
    pub(super) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr()
    }

    /// The first `len` bytes, at most the declared size.
    pub(super) fn into_vec(mut self, len: usize) -> Vec<u8> {
        self.report_overrun();
        let mut bytes = std::mem::take(&mut *self.bytes);
        let len = len.min(self.size);
        // The spare room may hold plaintext.
        zeroize::Zeroize::zeroize(&mut bytes[len..]);
        bytes.truncate(len);
        bytes
    }

    fn overrun(&self) -> bool {
        self.bytes.iter().skip(self.size).any(|byte| *byte != UNTOUCHED)
    }

    /// Logs the first overrun only: a client may be able to cause them at will.
    fn report_overrun(&self) {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if self.overrun() && !REPORTED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                buffer_size = self.size,
                "the PKCS#11 provider wrote past the end of an output buffer; this is a bug in \
                 the provider. The stray bytes were contained. Later cases are not logged"
            );
        }
    }
}

impl Drop for OutputBuffer {
    fn drop(&mut self) {
        self.report_overrun();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_overrun_is_noticed_even_if_it_writes_zeros() {
        let mut buffer = OutputBuffer::new(8).unwrap();
        assert!(!buffer.overrun());
        buffer.bytes[..8].fill(UNTOUCHED ^ 0xFF);
        assert!(!buffer.overrun(), "the declared size may be used");
        buffer.bytes[8] = 0;
        assert!(buffer.overrun());
        assert_eq!(buffer.into_vec(100), [UNTOUCHED ^ 0xFF; 8]);
    }

    #[test]
    fn an_impossible_size_is_refused() {
        for size in [usize::MAX, usize::MAX / 2] {
            assert_eq!(OutputBuffer::new(size).err(), Some(CkRv::HOST_MEMORY));
        }
    }
}
