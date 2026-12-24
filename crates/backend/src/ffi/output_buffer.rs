//! Output buffers for the provider, with spare room behind the declared size.
//!
//! Some providers write past the end of an output buffer. openCryptoki writes up to
//! 8 bytes too many when it rejects a corrupted AES-KWP ciphertext. In the daemon
//! that would damage the heap that all clients share, so stray bytes land in the
//! spare room instead. The provider is always told the size that the client gave.
//!
//! A client may declare a huge buffer for a small result. The system provides memory
//! only for the parts that are written, so nothing here writes to a part that the
//! provider left alone.

use pkcs11_proxy_ng_types::{CkResult, CkRv};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

/// More than the largest block that a provider produces at once: 1024 bytes for a
/// 8192-bit RSA key.
pub(super) const SPARE_BYTES: usize = 1024;

/// Content of the spare room. Stray zeros must be visible as well.
const UNTOUCHED: u8 = 0xA5;

/// An output buffer of `size` bytes. Wiped when dropped.
pub(super) struct OutputBuffer {
    bytes: Vec<u8>,
    size: usize,
}

impl OutputBuffer {
    pub(super) fn new(size: usize) -> CkResult<Self> {
        let total = size.checked_add(SPARE_BYTES).ok_or(CkRv::HOST_MEMORY)?;
        let mut bytes = zeroed(total)?;
        bytes[size..].fill(UNTOUCHED);
        Ok(Self { bytes, size })
    }

    /// Never NULL, also for an empty buffer.
    pub(super) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr()
    }

    /// The first `len` bytes, at most the declared size.
    pub(super) fn into_vec(self, len: usize) -> Vec<u8> {
        // A copy, so that the result does not keep the whole buffer.
        self.bytes[..len.min(self.size)].to_vec()
    }

    fn overrun(&self) -> bool {
        self.bytes[self.size..].iter().any(|byte| *byte != UNTOUCHED)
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
        // The buffer may hold plaintext, also in the spare room.
        const BLOCK: usize = 4096;
        for block in self.bytes.chunks_mut(BLOCK) {
            if *block != [0; BLOCK][..block.len()] {
                block.zeroize();
            }
        }
    }
}

/// `len` zero bytes that use no memory until they are written, if `len` is large.
fn zeroed(len: usize) -> CkResult<Vec<u8>> {
    let layout = std::alloc::Layout::array::<u8>(len).map_err(|_| CkRv::HOST_MEMORY)?;
    if layout.size() == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: the size is not zero.
    let start = unsafe { std::alloc::alloc_zeroed(layout) };
    if start.is_null() {
        return Err(CkRv::HOST_MEMORY);
    }
    // SAFETY: `start` comes from the global allocator with the layout of a `Vec<u8>` of
    // this capacity, and all `len` bytes are initialized.
    Ok(unsafe { Vec::from_raw_parts(start, len, len) })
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

    /// Eight clients that declare 512 MiB for a digest must not use 4 GB.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_huge_buffer_with_a_small_result_uses_little_memory() {
        let resident = || {
            let status = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap();
            let line = status.lines().find(|line| line.starts_with("Rss:")).unwrap();
            line.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() / 1024
        };
        let before = resident();
        let mut buffers: Vec<_> =
            (0..4).map(|_| OutputBuffer::new(512 * 1024 * 1024).unwrap()).collect();
        for buffer in &mut buffers {
            buffer.bytes[..32].fill(7);
        }
        let results: Vec<_> = buffers.into_iter().map(|buffer| buffer.into_vec(32)).collect();
        assert!(results.iter().all(|result| *result == [7; 32] && result.capacity() < 100));
        // Other tests of this process run at the same time.
        assert!(resident() < before + 300, "{before} MiB before, {} MiB after", resident());
    }
}
