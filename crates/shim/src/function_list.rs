use std::sync::LazyLock;

use cryptoki_sys::*;

use crate::function_registry::build_function_list;

static FUNC_LIST: LazyLock<&'static CK_FUNCTION_LIST> =
    LazyLock::new(|| leak_function_list(build_function_list()));

/// Zero the padding between a function list's leading `CK_VERSION` and its
/// first function pointer. A C module's lists are static data, where it is
/// zero, and applications may compare lists byte for byte; without this they
/// would read uninitialized memory. A move does not have to preserve padding,
/// so call this once the list is where the application will see it.
pub(crate) fn zero_version_padding<T>(list: &mut T) {
    let version = size_of::<CK_VERSION>();
    // Empty where the platform packs PKCS#11 structs (Windows).
    let padding = align_of::<T>().saturating_sub(version);
    // SAFETY: every function list starts with a `CK_VERSION` followed by a
    // pointer, so these bytes lie inside `T` and belong to no field.
    unsafe { std::ptr::from_mut(list).cast::<u8>().add(version).write_bytes(0, padding) };
}

/// Give a function list its permanent address, with zeroed padding.
pub(crate) fn leak_function_list<T>(list: T) -> &'static T {
    let list = Box::leak(Box::new(list));
    zero_version_padding(list);
    list
}

pub fn get_function_list() -> *mut CK_FUNCTION_LIST {
    *FUNC_LIST as *const CK_FUNCTION_LIST as *mut CK_FUNCTION_LIST
}

fn build_function_list() -> CK_FUNCTION_LIST {
    build_function_list!(CK_FUNCTION_LIST, CK_VERSION { major: 2, minor: 40 })
}
