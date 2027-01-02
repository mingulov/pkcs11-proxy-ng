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
use zeroize::{DefaultIsZeroes, Zeroize};

/// More than the largest block that a provider produces at once: 1024 bytes for a
/// 8192-bit RSA key.
pub(super) const SPARE_BYTES: usize = 1024;

/// Content of the spare room. Stray zeros must be visible as well.
const UNTOUCHED: u8 = 0xA5;

/// Numbers whose value is zero if all their bytes are.
pub(super) trait Number: DefaultIsZeroes + PartialEq {}
impl Number for u8 {}
impl Number for cryptoki_sys::CK_ULONG {}

/// Zeros at a fixed address that use no memory until they are written, if there are many.
/// Wiped when dropped.
pub(super) struct ZeroedBuffer<T: Number> {
    numbers: Vec<T>,
    /// Behind this, nothing is written unless the provider makes a mistake.
    expected: usize,
}

impl<T: Number> ZeroedBuffer<T> {
    pub(super) fn new(len: usize) -> CkResult<Self> {
        Self::with_room(len, 0)
    }

    /// `room` more numbers behind the expected ones, for stray writes.
    pub(super) fn with_room(expected: usize, room: usize) -> CkResult<Self> {
        let len = expected.checked_add(room).ok_or(CkRv::HOST_MEMORY)?;
        let layout = std::alloc::Layout::array::<T>(len).map_err(|_| CkRv::HOST_MEMORY)?;
        if layout.size() == 0 {
            return Ok(Self { numbers: Vec::new(), expected });
        }
        // SAFETY: the size is not zero.
        let start = unsafe { std::alloc::alloc_zeroed(layout) }.cast::<T>();
        if start.is_null() {
            return Err(CkRv::HOST_MEMORY);
        }
        // SAFETY: `start` comes from the global allocator with the layout of a `Vec<T>` of
        // this capacity, and `len` numbers of which all bytes are zero are initialized.
        let numbers = unsafe { Vec::from_raw_parts(start, len, len) };
        Ok(Self { numbers, expected })
    }

    // Not through a slice, so that the pointer stays valid when the slice is read later.
    pub(super) fn as_mut_ptr(&mut self) -> *mut T {
        self.numbers.as_mut_ptr()
    }

    pub(super) fn as_ptr(&self) -> *const T {
        self.numbers.as_ptr()
    }
}

impl<T: Number> std::ops::Deref for ZeroedBuffer<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.numbers
    }
}

impl<T: Number> std::ops::DerefMut for ZeroedBuffer<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.numbers
    }
}

impl<T: Number> Drop for ZeroedBuffer<T> {
    fn drop(&mut self) {
        // Reading a part that was never written uses no memory, writing it would.
        for (index, block) in self.numbers.chunks_mut(512).enumerate() {
            if *block != [T::default(); 512][..block.len()] {
                block.zeroize();
            } else if index * 512 >= self.expected {
                // A stray write has no gaps, so the rest was not touched either.
                break;
            }
        }
    }
}

/// An output buffer of `size` bytes. Wiped when dropped, with the spare room, which may
/// hold plaintext as well.
pub(super) struct OutputBuffer {
    bytes: ZeroedBuffer<u8>,
    size: usize,
}

impl OutputBuffer {
    pub(super) fn new(size: usize) -> CkResult<Self> {
        let total = size.checked_add(SPARE_BYTES).ok_or(CkRv::HOST_MEMORY)?;
        let mut bytes = ZeroedBuffer::new(total)?;
        bytes[size..].fill(UNTOUCHED);
        Ok(Self { bytes, size })
    }

    /// Never NULL, also for an empty buffer.
    pub(super) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_mut_ptr()
    }

    pub(super) fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }

    /// A copy of the first `len` bytes, at most the declared size.
    pub(super) fn copy(&self, len: usize) -> Vec<u8> {
        self.bytes[..len.min(self.size)].to_vec()
    }

    /// The first `len` bytes, at most the declared size.
    pub(super) fn into_vec(self, len: usize) -> Vec<u8> {
        // A copy, so that the result does not keep the whole buffer.
        self.copy(len)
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

    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    fn resident() -> usize {
        let status = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap();
        let line = status.lines().find(|line| line.starts_with("Rss:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() / 1024
    }

    #[test]
    // The buffers need more addresses than a 32-bit process has.
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    fn a_huge_attribute_buffer_with_a_small_value_uses_little_memory() {
        use crate::ffi::ffi_conversion::FfiAttributeQueries;
        use pkcs11_proxy_ng_types::{CkAttributeQuery, CkAttributeType};
        let before = resident();
        let queries = [CkAttributeQuery {
            attr_type: CkAttributeType::LABEL,
            buffer_present: true,
            buffer_len: 512 * 1024 * 1024,
            nested: None,
        }];
        let mut kept: Vec<_> =
            (0..4).map(|_| FfiAttributeQueries::from_queries(&queries).unwrap()).collect();
        for query in &mut kept {
            query.attrs[0].ulValueLen = 5;
        }
        let values: Vec<_> = kept.iter().map(|q| q.readback(&queries, CkRv::OK)).collect();
        drop(kept);
        assert!(values.iter().all(|value| value[0].value.as_ref().unwrap().len() == 5));
        assert!(resident() < before + 300, "{before} MiB before, {} MiB after", resident());
    }

    /// Eight clients that declare 512 MiB for a digest must not use 4 GB.
    #[test]
    // The buffers need more addresses than a 32-bit process has.
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    fn a_huge_buffer_with_a_small_result_uses_little_memory() {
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
