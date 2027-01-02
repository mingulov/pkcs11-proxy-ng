//! The signature of a one-time password mechanism: `CK_OTP_SIGNATURE_INFO`.
//!
//! It is the only `C_Sign` result that is not plain bytes. The provider writes
//! a structure into the caller's buffer, with pointers into that same buffer.
//! The daemon replaces them by offsets, and the shim makes addresses in the
//! application's buffer of them.

use crate::error::CkRv;
use crate::shape_descriptors::ParamAbi;

/// Move every pointer of the `CK_OTP_SIGNATURE_INFO` in `signature` from a
/// buffer at address `from` to one at address `to`. NULL stays NULL.
///
/// The daemon calls it with `to == 0`, the shim with `from == 0`. An offset is
/// never 0, because the structure itself is at the start of the buffer.
///
/// # Errors
///
/// `DEVICE_ERROR`, with `signature` unchanged, if a pointer is not inside the
/// buffer, or names a part that itself holds pointers.
pub fn rebase_otp_signature(
    signature: &mut [u8],
    abi: ParamAbi,
    from: u64,
    to: u64,
) -> Result<(), CkRv> {
    // `{ CK_OTP_PARAM *pParams; CK_ULONG ulCount; }` and
    // `{ CK_OTP_PARAM_TYPE type; void *pValue; CK_ULONG ulValueLen; }`.
    // No ABI has padding in them: both integer widths are the same inside one
    // ABI, or the ABI is packed.
    let (pointer, ulong) = (abi.pointer_size(), abi.ulong_size());
    let (head, entry) = (pointer + ulong, 2 * ulong + pointer);
    let read = |at: usize, width: usize| -> Result<u64, CkRv> {
        let bytes = signature.get(at..at + width).ok_or(CkRv::DEVICE_ERROR)?;
        Ok(bytes.iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte)))
    };
    // The offset of a pointer whose `length` bytes lie inside the buffer and
    // start at `first` or later.
    let locate = |address: u64, length: u64, first: usize| -> Result<usize, CkRv> {
        let offset = address.checked_sub(from).ok_or(CkRv::DEVICE_ERROR)?;
        let end = offset.checked_add(length).ok_or(CkRv::DEVICE_ERROR)?;
        if offset < first as u64 || end > signature.len() as u64 {
            return Err(CkRv::DEVICE_ERROR);
        }
        Ok(offset as usize)
    };

    let mut moved = Vec::new();
    let mut relocate = |cell: usize, offset: usize| -> Result<(), CkRv> {
        let address = to.checked_add(offset as u64).ok_or(CkRv::DEVICE_ERROR)?;
        if pointer == 4 && address > u64::from(u32::MAX) {
            return Err(CkRv::DEVICE_ERROR);
        }
        moved.push((cell, address));
        Ok(())
    };
    let (params, count) = (read(0, pointer)?, read(pointer, ulong)?);
    if params == 0 {
        return Ok(());
    }
    let size = count.checked_mul(entry as u64).ok_or(CkRv::DEVICE_ERROR)?;
    let array = locate(params, size, head)?;
    relocate(0, array)?;
    let array_end = array + size as usize;
    for param in (array..array_end).step_by(entry) {
        let value = read(param + ulong, pointer)?;
        if value == 0 {
            continue;
        }
        let length = read(param + ulong + pointer, ulong)?;
        let offset = locate(value, length, head)?;
        if length != 0 && offset < array_end && offset + length as usize > array {
            return Err(CkRv::DEVICE_ERROR);
        }
        relocate(param + ulong, offset)?;
    }
    for (cell, address) in moved {
        signature[cell..cell + pointer].copy_from_slice(&address.to_le_bytes()[..pointer]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABIS: [ParamAbi; 4] = [
        ParamAbi::Lp64NativeLe,
        ParamAbi::Ilp32NativeLe,
        ParamAbi::Llp64Packed1Le,
        ParamAbi::Ilp32Packed1Le,
    ];

    /// A signature at address `base`: the head, then `params`, then `tail`.
    /// A parameter is (type, pValue, ulValueLen).
    fn signature(
        abi: ParamAbi,
        array: u64,
        count: u64,
        params: &[[u64; 3]],
        tail: &[u8],
    ) -> Vec<u8> {
        let (pointer, ulong) = (abi.pointer_size(), abi.ulong_size());
        let mut out = array.to_le_bytes()[..pointer].to_vec();
        out.extend(&count.to_le_bytes()[..ulong]);
        for [kind, value, length] in params {
            out.extend(&kind.to_le_bytes()[..ulong]);
            out.extend(&value.to_le_bytes()[..pointer]);
            out.extend(&length.to_le_bytes()[..ulong]);
        }
        out.extend(tail);
        out
    }

    fn sizes(abi: ParamAbi) -> (u64, u64) {
        let (pointer, ulong) = (abi.pointer_size() as u64, abi.ulong_size() as u64);
        (pointer + ulong, pointer + 2 * ulong)
    }

    #[test]
    fn pointers_move_to_the_other_buffer_and_back_in_every_abi() {
        for abi in ABIS {
            let (head, entry) = sizes(abi);
            let at = |base: u64| {
                let values = base + head + 3 * entry;
                let params = [[3, values, 6], [4, 0, 9], [5, values + 6, 0]];
                signature(abi, base + head, 3, &params, b"755224")
            };
            let mut bytes = at(0x1234_5671);
            rebase_otp_signature(&mut bytes, abi, 0x1234_5671, 0).unwrap();
            assert_eq!(bytes, at(0), "{abi:?}: only offsets leave the daemon");
            rebase_otp_signature(&mut bytes, abi, 0, 0x7001).unwrap();
            assert_eq!(bytes, at(0x7001), "{abi:?}");
        }
    }

    #[test]
    fn a_signature_without_parameters_has_nothing_to_move() {
        for abi in ABIS {
            let mut bytes = signature(abi, 0, 5, &[], &[]);
            let before = bytes.clone();
            rebase_otp_signature(&mut bytes, abi, 0x1000, 0).unwrap();
            assert_eq!(bytes, before);
        }
    }

    #[test]
    fn pointers_outside_the_signature_are_refused_and_nothing_changes() {
        for abi in ABIS {
            let (head, entry) = sizes(abi);
            let base = 0x1000;
            let value = base + head + entry;
            let huge = u64::MAX >> (64 - 8 * abi.ulong_size());
            let one = |array, count, value, length| {
                signature(abi, array, count, &[[3, value, length]], b"755224")
            };
            let cases = [
                ("array before the buffer", one(base - 1, 1, value, 6)),
                ("array over the head", one(base, 1, value, 6)),
                ("array past the end", one(base + head, 2, value, 6)),
                ("count that overflows", one(base + head, huge, value, 6)),
                ("value before the buffer", one(base + head, 1, 8, 6)),
                ("value over the head", one(base + head, 1, base, 1)),
                ("value over the array", one(base + head, 1, value - 1, 2)),
                ("value past the end", one(base + head, 1, value, 7)),
                ("value length that overflows", one(base + head, 1, value, huge)),
                ("shorter than the structure", vec![0; head as usize - 1]),
                ("empty", Vec::new()),
            ];
            for (name, mut bytes) in cases {
                let before = bytes.clone();
                let result = rebase_otp_signature(&mut bytes, abi, base, 0);
                assert_eq!(result, Err(CkRv::DEVICE_ERROR), "{abi:?}: {name}");
                assert_eq!(bytes, before, "{abi:?}: {name}");
            }
        }
    }
}
