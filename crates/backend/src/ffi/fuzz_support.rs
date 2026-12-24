//! Entry point for the `fuzz_mechanism_ffi` harness and its seed gate
//! (`crates/backend/tests/fuzz_seed_semantics.rs`).
//!
//! `mechanism_to_ffi` builds native memory that a provider then reads through
//! raw pointers, so checking its return value proves little. This module plays
//! the provider: it reads every pointer/length pair it can reach from the
//! `CK_MECHANISM` and writes every output buffer. An out-of-bounds or dangling
//! pointer is then reported by AddressSanitizer. `#[doc(hidden)]`: public only
//! for that sharing, not part of the crate's supported API.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{MaybeUninit, size_of};

use cryptoki_sys as ck;
use pkcs11_proxy_ng_types::mechanism_registry::{DiscoveryMode, MechanismRegistry};
use pkcs11_proxy_ng_types::shape_descriptors::{Operation, ParamAbi};
use pkcs11_proxy_ng_types::{
    CkMechanism, CkMechanismParams, CkMechanismType, CkResult, CkRv, PointerBytes,
    ValidatedMechanismParams,
};

use super::ffi_conversion::mechanism::{
    FfiHashSignAdditionalContext, FfiKmacParams, FfiMuGenParams, FfiSignAdditionalContext,
};
use super::ffi_conversion::mechanism_to_ffi;

/// Validates `mechanism` as the daemon does before the native conversion.
///
/// Typed parameters validate against a registry that binds each mechanism in
/// the tree to its own shape, so every shape is reachable under any mechanism
/// number. Untyped (flat) parameters use the embedded default registry, which
/// decides what may be forwarded.
pub fn fuzz_validate_mechanism(mechanism: &CkMechanism) -> CkResult<ValidatedMechanismParams> {
    static DEFAULT: std::sync::LazyLock<MechanismRegistry> = std::sync::LazyLock::new(|| {
        MechanismRegistry::load(None).expect("embedded registry must load")
    });
    let mut shapes = HashMap::new();
    bind_shapes(mechanism, &mut shapes);
    let bound;
    let registry = if shapes.is_empty() {
        &*DEFAULT
    } else {
        bound = MechanismRegistry::from_parts(
            shapes,
            HashSet::new(),
            HashSet::new(),
            DiscoveryMode::Transparent,
            String::from("fuzz-binding"),
        );
        &bound
    };
    let abi = ParamAbi::native().ok_or(CkRv::MECHANISM_PARAM_INVALID)?;
    ValidatedMechanismParams::validate(mechanism, registry, Operation::General, abi, abi)
}

fn bind_shapes(mechanism: &CkMechanism, shapes: &mut HashMap<u64, String>) {
    let Some(params) = &mechanism.params else { return };
    if let Some(shape) = params.canonical_shape_name() {
        shapes.insert(mechanism.mechanism_type.0, shape.to_string());
    }
    match params {
        CkMechanismParams::Kip(p) => {
            p.mechanism.iter().for_each(|inner| bind_shapes(inner, shapes));
        }
        CkMechanismParams::CmsSig(p) => {
            bind_shapes(&p.signing_mechanism, shapes);
            bind_shapes(&p.digest_mechanism, shapes);
        }
        _ => {}
    }
}

/// Converts `validated` and uses the result as a provider would.
///
/// Returns whether the provider saw a parameter. Panics when the native form
/// contradicts the input; invalid pointers are left to the sanitizer.
pub fn exercise_mechanism_to_ffi(validated: &ValidatedMechanismParams) -> CkResult<bool> {
    // Moving the owner must not move the memory the provider was given.
    let ffi = Box::new(mechanism_to_ffi(validated)?);
    let mechanism = validated.mechanism();
    let native = ffi.ck_mechanism();
    assert_eq!({ native.mechanism } as u64, mechanism.mechanism_type.0);

    let before = ffi.output_params();
    assert!(ffi.output_params_equal(&before), "output probe must match the output snapshot");
    // SAFETY: `ffi` owns all memory reachable from `native` and outlives it.
    unsafe { use_as_provider(&native, mechanism.params.as_ref()) };
    let after = ffi.output_params();
    assert!(ffi.output_params_equal(&after), "output probe must match after provider writes");
    Ok(!{ native.pParameter }.is_null())
}

/// True when a legacy value declares more bytes than one of its buffers holds.
///
/// `CK_SKIPJACK_PRIVATE_WRAP_PARAMS` and `CK_KEA_DERIVE_PARAMS` forward such
/// lengths on purpose (see `reconstruct_skipjack_private_wrap*` and
/// `reconstruct_kea_derive_legacy_mismatch_uses_a`), so a provider can read
/// past the buffer. The harness skips exactly these values: any other
/// over-long length still fails.
pub fn has_known_overlong_length(params: &CkMechanismParams) -> bool {
    let overlong = |leg: &PointerBytes, declared: u64| {
        leg.as_present().is_some_and(|bytes| (bytes.len() as u64) < declared)
    };
    match params {
        CkMechanismParams::SkipjackPrivateWrap(p) => {
            overlong(&p.password_presence, p.password_length)
                || overlong(&p.base_g_presence, p.prime_p_presence.declared_len())
        }
        CkMechanismParams::KeaDerive(p) => {
            overlong(&p.random_b_presence, p.random_a_presence.declared_len())
        }
        CkMechanismParams::Kip(p) => p
            .mechanism
            .as_ref()
            .and_then(|m| m.params.as_ref())
            .is_some_and(has_known_overlong_length),
        CkMechanismParams::CmsSig(p) => [&p.signing_mechanism, &p.digest_mechanism]
            .into_iter()
            .filter_map(|m| m.params.as_ref())
            .any(has_known_overlong_length),
        _ => false,
    }
}

/// Reads `len` bytes at `ptr`. NULL is skipped: a NULL pointer may carry the
/// caller's length unchanged.
unsafe fn read_bytes(ptr: *const c_void, len: usize) {
    if ptr.is_null() {
        return;
    }
    for offset in 0..len {
        // `MaybeUninit`: structs are read whole, padding included.
        let _ = unsafe { ptr.cast::<MaybeUninit<u8>>().add(offset).read_volatile() };
    }
}

/// Writes `len` bytes at `ptr`, unless `ptr` is NULL.
unsafe fn write_bytes(ptr: *mut c_void, len: usize) {
    if !ptr.is_null() {
        unsafe { ptr.cast::<u8>().write_bytes(0xA5, len) };
    }
}

fn bytes_for(bits: ck::CK_ULONG) -> usize {
    (bits as usize).div_ceil(8)
}

unsafe fn use_as_provider(native: &ck::CK_MECHANISM, params: Option<&CkMechanismParams>) {
    let (parameter, len) = (native.pParameter, native.ulParameterLen as usize);
    let Some(params) = params else {
        assert!(parameter.is_null() && len == 0, "no parameter must stay NULL/0");
        return;
    };
    unsafe { read_bytes(parameter, len) };
    if parameter.is_null() {
        return;
    }

    /// Copies the parameter as `$t`, checking its size and alignment first.
    macro_rules! load {
        ($t:ty) => {{
            assert_eq!(len, size_of::<$t>(), "parameter length must match its struct");
            assert!(parameter.cast::<$t>().is_aligned(), "parameter must be aligned");
            unsafe { parameter.cast::<$t>().read() }
        }};
    }
    /// Reads each listed `pointer, length` pair of struct `$t`.
    macro_rules! legs {
        ($t:ty: $($($ptr:ident).+, $($len:ident).+);+) => {{
            let s = load!($t);
            $(unsafe { read_bytes(s.$($ptr).+ as *const c_void, s.$($len).+ as usize) };)+
        }};
    }

    use CkMechanismParams as P;
    match params {
        P::RsaPkcsOaep(_) => legs!(ck::CK_RSA_PKCS_OAEP_PARAMS: pSourceData, ulSourceDataLen),
        P::Gcm(p) => {
            legs!(ck::CK_GCM_PARAMS: pIv, ulIvLen; pAAD, ulAADLen);
            // A provider that generates the IV writes up to the capacity.
            let s = load!(ck::CK_GCM_PARAMS);
            unsafe {
                write_bytes(s.pIv.cast(), if s.ulIvLen == 0 { 0 } else { p.iv_buffer_len as usize })
            };
        }
        P::GcmWrap(_) => legs!(ck::CK_GCM_WRAP_PARAMS: pIv, ulIvLen; pAAD, ulAADLen),
        P::Ccm(_) => legs!(ck::CK_CCM_PARAMS: pNonce, ulNonceLen; pAAD, ulAADLen),
        P::CcmWrap(_) => legs!(ck::CK_CCM_WRAP_PARAMS: pNonce, ulNonceLen; pAAD, ulAADLen),
        P::Rc5Cbc(_) => legs!(ck::CK_RC5_CBC_PARAMS: pIv, ulIvLen),
        P::AesCbcEncryptData(_) => legs!(ck::CK_AES_CBC_ENCRYPT_DATA_PARAMS: pData, length),
        P::DesCbcEncryptData(_) => legs!(ck::CK_DES_CBC_ENCRYPT_DATA_PARAMS: pData, length),
        P::AriaCbcEncryptData(_) => legs!(ck::CK_ARIA_CBC_ENCRYPT_DATA_PARAMS: pData, length),
        P::CamelliaCbcEncryptData(_) => {
            legs!(ck::CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS: pData, length)
        }
        P::SeedCbcEncryptData(_) => legs!(ck::CK_SEED_CBC_ENCRYPT_DATA_PARAMS: pData, length),
        P::ChaCha20(_) => {
            let s = load!(ck::CK_CHACHA20_PARAMS);
            unsafe {
                read_bytes(s.pBlockCounter.cast(), bytes_for(s.blockCounterBits));
                read_bytes(s.pNonce.cast(), bytes_for(s.ulNonceBits));
            }
        }
        P::Salsa20(_) => {
            let s = load!(ck::CK_SALSA20_PARAMS);
            unsafe {
                read_bytes(s.pBlockCounter.cast(), 8);
                read_bytes(s.pNonce.cast(), bytes_for(s.ulNonceBits));
            }
        }
        P::Salsa20ChaCha20Poly1305(_) => {
            legs!(ck::CK_SALSA20_CHACHA20_POLY1305_PARAMS: pNonce, ulNonceLen; pAAD, ulAADLen)
        }
        P::Ecdh1Derive(_) => {
            legs!(ck::CK_ECDH1_DERIVE_PARAMS: pSharedData, ulSharedDataLen; pPublicData, ulPublicDataLen)
        }
        P::Ecdh2Derive(_) => legs!(ck::CK_ECDH2_DERIVE_PARAMS:
            pSharedData, ulSharedDataLen; pPublicData, ulPublicDataLen; pPublicData2, ulPublicDataLen2),
        P::EcmqvDerive(_) => legs!(ck::CK_ECMQV_DERIVE_PARAMS:
            pSharedData, ulSharedDataLen; pPublicData, ulPublicDataLen; pPublicData2, ulPublicDataLen2),
        P::X942Dh1Derive(_) => legs!(ck::CK_X9_42_DH1_DERIVE_PARAMS:
            pOtherInfo, ulOtherInfoLen; pPublicData, ulPublicDataLen),
        P::X942Dh2Derive(_) => legs!(ck::CK_X9_42_DH2_DERIVE_PARAMS:
            pOtherInfo, ulOtherInfoLen; pPublicData, ulPublicDataLen; pPublicData2, ulPublicDataLen2),
        P::X942MqvDerive(_) => legs!(ck::CK_X9_42_MQV_DERIVE_PARAMS:
            OtherInfo, ulOtherInfoLen; PublicData, ulPublicDataLen; PublicData2, ulPublicDataLen2),
        P::Hkdf(_) => legs!(ck::CK_HKDF_PARAMS: pSalt, ulSaltLen; pInfo, ulInfoLen),
        P::Eddsa(_) => legs!(ck::CK_EDDSA_PARAMS: pContextData, ulContextDataLen),
        P::Gostr3410Derive(_) => {
            legs!(ck::CK_GOSTR3410_DERIVE_PARAMS: pPublicData, ulPublicDataLen; pUKM, ulUKMLen)
        }
        P::Gostr3410KeyWrap(_) => {
            legs!(ck::CK_GOSTR3410_KEY_WRAP_PARAMS: pWrapOID, ulWrapOIDLen; pUKM, ulUKMLen)
        }
        P::KeaDerive(_) => legs!(ck::CK_KEA_DERIVE_PARAMS:
            RandomA, ulRandomLen; RandomB, ulRandomLen; PublicData, ulPublicDataLen),
        P::EcdhAesKeyWrap(_) => {
            legs!(ck::CK_ECDH_AES_KEY_WRAP_PARAMS: pSharedData, ulSharedDataLen)
        }
        P::RsaAesKeyWrap(_) => {
            let s = load!(ck::CK_RSA_AES_KEY_WRAP_PARAMS);
            if !s.pOAEPParams.is_null() {
                let oaep = unsafe { s.pOAEPParams.read() };
                unsafe { read_bytes(oaep.pSourceData, oaep.ulSourceDataLen as usize) };
            }
        }
        P::KeyWrapSetOaep(_) => legs!(ck::CK_KEY_WRAP_SET_OAEP_PARAMS: pX, ulXLen),
        P::Pbe(_) => {
            legs!(ck::CK_PBE_PARAMS: pPassword, ulPasswordLen; pSalt, ulSaltLen);
            // The provider returns a fixed 8-byte IV here.
            let iv = load!(ck::CK_PBE_PARAMS).pInitVector;
            unsafe { write_bytes(iv.cast(), 8) };
        }
        P::Pkcs5Pbkd2(_) => legs!(ck::CK_PKCS5_PBKD2_PARAMS2:
            pSaltSourceData, ulSaltSourceDataLen; pPrfData, ulPrfDataLen; pPassword, ulPasswordLen),
        P::TlsPrf(_) => {
            legs!(ck::CK_TLS_PRF_PARAMS: pSeed, ulSeedLen; pLabel, ulLabelLen);
            let s = load!(ck::CK_TLS_PRF_PARAMS);
            unsafe { use_prf_output(s.pOutput, s.pulOutputLen) };
        }
        P::WtlsPrf(_) => {
            legs!(ck::CK_WTLS_PRF_PARAMS: pSeed, ulSeedLen; pLabel, ulLabelLen);
            let s = load!(ck::CK_WTLS_PRF_PARAMS);
            unsafe { use_prf_output(s.pOutput, s.pulOutputLen) };
        }
        P::TlsKdf(_) => legs!(ck::CK_TLS_KDF_PARAMS:
            pLabel, ulLabelLength; pContextData, ulContextDataLength;
            RandomInfo.pClientRandom, RandomInfo.ulClientRandomLen;
            RandomInfo.pServerRandom, RandomInfo.ulServerRandomLen),
        P::Ssl3MasterKeyDerive(_) => {
            legs!(ck::CK_SSL3_MASTER_KEY_DERIVE_PARAMS:
                RandomInfo.pClientRandom, RandomInfo.ulClientRandomLen;
                RandomInfo.pServerRandom, RandomInfo.ulServerRandomLen);
            let version = load!(ck::CK_SSL3_MASTER_KEY_DERIVE_PARAMS).pVersion;
            unsafe { write_bytes(version.cast(), size_of::<ck::CK_VERSION>()) };
        }
        P::Tls12MasterKeyDerive(_) => {
            legs!(ck::CK_TLS12_MASTER_KEY_DERIVE_PARAMS:
                RandomInfo.pClientRandom, RandomInfo.ulClientRandomLen;
                RandomInfo.pServerRandom, RandomInfo.ulServerRandomLen);
            let version = load!(ck::CK_TLS12_MASTER_KEY_DERIVE_PARAMS).pVersion;
            unsafe { write_bytes(version.cast(), size_of::<ck::CK_VERSION>()) };
        }
        P::Tls12ExtendedMasterKeyDerive(_) => {
            legs!(ck::CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS: pSessionHash, ulSessionHashLen);
            let version = load!(ck::CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS).pVersion;
            unsafe { write_bytes(version.cast(), size_of::<ck::CK_VERSION>()) };
        }
        P::WtlsMasterKeyDerive(_) => {
            legs!(ck::CK_WTLS_MASTER_KEY_DERIVE_PARAMS:
                RandomInfo.pClientRandom, RandomInfo.ulClientRandomLen;
                RandomInfo.pServerRandom, RandomInfo.ulServerRandomLen);
            let version = load!(ck::CK_WTLS_MASTER_KEY_DERIVE_PARAMS).pVersion;
            unsafe { write_bytes(version.cast(), 1) };
        }
        // The two TLS layouts differ only by a trailing hash mechanism.
        P::Ssl3KeyMat(p) if p.prf_hash_mechanism == CkMechanismType(0) => {
            legs!(ck::CK_SSL3_KEY_MAT_PARAMS:
                RandomInfo.pClientRandom, RandomInfo.ulClientRandomLen;
                RandomInfo.pServerRandom, RandomInfo.ulServerRandomLen);
            let s = load!(ck::CK_SSL3_KEY_MAT_PARAMS);
            unsafe { use_key_mat_out(s.pReturnedKeyMaterial, bytes_for(s.ulIVSizeInBits)) };
        }
        P::Ssl3KeyMat(_) => {
            legs!(ck::CK_TLS12_KEY_MAT_PARAMS:
                RandomInfo.pClientRandom, RandomInfo.ulClientRandomLen;
                RandomInfo.pServerRandom, RandomInfo.ulServerRandomLen);
            let s = load!(ck::CK_TLS12_KEY_MAT_PARAMS);
            unsafe { use_key_mat_out(s.pReturnedKeyMaterial, bytes_for(s.ulIVSizeInBits)) };
        }
        P::WtlsKeyMat(_) => {
            legs!(ck::CK_WTLS_KEY_MAT_PARAMS:
                RandomInfo.pClientRandom, RandomInfo.ulClientRandomLen;
                RandomInfo.pServerRandom, RandomInfo.ulServerRandomLen);
            let s = load!(ck::CK_WTLS_KEY_MAT_PARAMS);
            if !s.pReturnedKeyMaterial.is_null() {
                let out = unsafe { s.pReturnedKeyMaterial.read() };
                unsafe { write_bytes(out.pIV.cast(), bytes_for(s.ulIVSizeInBits)) };
            }
        }
        P::IkePrfDerive(_) => legs!(ck::CK_IKE_PRF_DERIVE_PARAMS: pNi, ulNiLen; pNr, ulNrLen),
        P::Ike1PrfDerive(_) => {
            legs!(ck::CK_IKE1_PRF_DERIVE_PARAMS: pCKYi, ulCKYiLen; pCKYr, ulCKYrLen)
        }
        P::Ike1ExtendedDerive(_) => {
            legs!(ck::CK_IKE1_EXTENDED_DERIVE_PARAMS: pExtraData, ulExtraDataLen)
        }
        P::Ike2PrfPlusDerive(_) => {
            legs!(ck::CK_IKE2_PRF_PLUS_DERIVE_PARAMS: pSeedData, ulSeedDataLen)
        }
        P::Sp800108Kdf(_) => {
            let s = load!(ck::CK_SP800_108_KDF_PARAMS);
            unsafe {
                use_prf_data(s.pDataParams, s.ulNumberOfDataParams);
                use_derived_keys(s.pAdditionalDerivedKeys, s.ulAdditionalDerivedKeys);
            }
        }
        P::Sp800108FeedbackKdf(_) => {
            legs!(ck::CK_SP800_108_FEEDBACK_KDF_PARAMS: pIV, ulIVLen);
            let s = load!(ck::CK_SP800_108_FEEDBACK_KDF_PARAMS);
            unsafe {
                use_prf_data(s.pDataParams, s.ulNumberOfDataParams);
                use_derived_keys(s.pAdditionalDerivedKeys, s.ulAdditionalDerivedKeys);
            }
        }
        P::Otp(_) => {
            let s = load!(ck::CK_OTP_PARAMS);
            if !s.pParams.is_null() {
                for index in 0..s.ulCount as usize {
                    let item = unsafe { s.pParams.add(index).read() };
                    unsafe { read_bytes(item.pValue, item.ulValueLen as usize) };
                }
            }
        }
        P::Kip(p) => {
            legs!(ck::CK_KIP_PARAMS: pSeed, ulSeedLen);
            let nested = load!(ck::CK_KIP_PARAMS).pMechanism;
            assert_eq!(nested.is_null(), p.mechanism.is_none());
            if let Some(inner) = p.mechanism.as_deref() {
                unsafe { use_as_provider(&nested.read(), inner.params.as_ref()) };
            }
        }
        P::CmsSig(p) => {
            legs!(ck::CK_CMS_SIG_PARAMS:
                pRequestedAttributes, ulRequestedAttributesLen;
                pRequiredAttributes, ulRequiredAttributesLen);
            let s = load!(ck::CK_CMS_SIG_PARAMS);
            unsafe {
                // NUL-terminated: `strlen` runs off a missing terminator.
                let _ = std::ffi::CStr::from_ptr(s.pContentType.cast()).to_bytes().len();
                use_as_provider(&s.pSigningMechanism.read(), p.signing_mechanism.params.as_ref());
                use_as_provider(&s.pDigestMechanism.read(), p.digest_mechanism.params.as_ref());
            }
        }
        P::SkipjackPrivateWrap(_) => legs!(ck::CK_SKIPJACK_PRIVATE_WRAP_PARAMS:
            pPassword, ulPasswordLen; pPublicData, ulPublicDataLen; pRandomA, ulRandomLen;
            pPrimeP, ulPAndGLen; pBaseG, ulPAndGLen; pSubprimeQ, ulQLen),
        P::SkipjackRelayx(_) => legs!(ck::CK_SKIPJACK_RELAYX_PARAMS:
            pOldWrappedX, ulOldWrappedXLen; pOldPassword, ulOldPasswordLen;
            pOldPublicData, ulOldPublicDataLen; pOldRandomA, ulOldRandomLen;
            pNewPassword, ulNewPasswordLen; pNewPublicData, ulNewPublicDataLen;
            pNewRandomA, ulNewRandomLen),
        P::SignAdditionalContext(_) if len == size_of::<FfiSignAdditionalContext>() => {
            legs!(FfiSignAdditionalContext: p_context, ul_context_len)
        }
        P::SignAdditionalContext(_) => {
            legs!(FfiHashSignAdditionalContext: p_context, ul_context_len)
        }
        P::Kmac(_) => legs!(FfiKmacParams: p_customization_string, ul_customization_string_len),
        P::MuGen(_) => legs!(FfiMuGenParams: p_tr, ul_tr_len; p_ctx, ul_ctx_len),
        P::KeyDerivationString(_) => legs!(ck::CK_KEY_DERIVATION_STRING_DATA: pData, ulLen),
        // Flat and scalar shapes hold no pointer with a length: reading the
        // parameter itself, above, covers them. The X3DH and X2RATCHET structs
        // hold pointers whose extent the struct does not state.
        _ => {}
    }
}

unsafe fn use_prf_output(output: *mut ck::CK_BYTE, len: *mut ck::CK_ULONG) {
    if !len.is_null() {
        unsafe { write_bytes(output.cast(), len.read() as usize) };
    }
}

unsafe fn use_key_mat_out(out: *mut ck::CK_SSL3_KEY_MAT_OUT, iv_len: usize) {
    if !out.is_null() {
        let out = unsafe { out.read() };
        unsafe {
            write_bytes(out.pIVClient.cast(), iv_len);
            write_bytes(out.pIVServer.cast(), iv_len);
        }
    }
}

unsafe fn use_prf_data(items: *mut ck::CK_PRF_DATA_PARAM, count: ck::CK_ULONG) {
    if items.is_null() {
        return;
    }
    for index in 0..count as usize {
        let item = unsafe { items.add(index).read() };
        unsafe { read_bytes(item.pValue, item.ulValueLen as usize) };
    }
}

unsafe fn use_derived_keys(keys: *mut ck::CK_DERIVED_KEY, count: ck::CK_ULONG) {
    if keys.is_null() {
        return;
    }
    for index in 0..count as usize {
        let key = unsafe { keys.add(index).read() };
        if !key.pTemplate.is_null() {
            for position in 0..key.ulAttributeCount as usize {
                let attribute = unsafe { key.pTemplate.add(position).read() };
                unsafe { read_bytes(attribute.pValue, attribute.ulValueLen as usize) };
            }
        }
        unsafe { write_bytes(key.phKey.cast(), size_of::<ck::CK_OBJECT_HANDLE>()) };
    }
}
